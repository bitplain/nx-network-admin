package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/nx-panel/addon-kit/addon"
	"golang.org/x/crypto/bcrypt"
	"nx-network-admin/observer"
)

//go:embed nx-addon.json ui
var assets embed.FS

func replyJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func replyError(w http.ResponseWriter, status int, err error) {
	replyJSON(w, status, map[string]string{"error": err.Error()})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		replyError(w, http.StatusUnsupportedMediaType, errors.New("Ожидался JSON"))
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		replyError(w, http.StatusBadRequest, errors.New("Некорректный запрос"))
		return false
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		replyError(w, http.StatusBadRequest, errors.New("Некорректный запрос"))
		return false
	}
	return true
}

func (c *controller) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || len(password) > 72 || subtle.ConstantTimeCompare([]byte(user), []byte(c.cfg.Username)) == 0 ||
			bcrypt.CompareHashAndPassword([]byte(c.cfg.PasswordHash), []byte(password)) != nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="Network Admin", charset="UTF-8"`)
			replyError(w, http.StatusUnauthorized, errors.New("Войдите в админку"))
			return
		}
		if c.readOnly() && r.Method != http.MethodGet && r.Method != http.MethodHead {
			replyError(w, http.StatusForbidden, errors.New("Аддон работает в режиме чтения"))
			return
		}
		if r.Method == "POST" {
			origin := r.Header.Get("Origin")
			expectedHost := r.Host
			if vip := c.vipWriteAddress(); vip != "" {
				if !c.fromWritableVIP(r) || !vipWriteRoute(r.URL.Path) {
					replyError(w, http.StatusForbidden, errors.New("Откройте админку через VIP для изменения настроек"))
					return
				}
				expectedHost = vip
			}
			if r.Header.Get("X-NX-Network-Admin") != "1" || (origin != "" && origin != "https://"+expectedHost) {
				replyError(w, http.StatusForbidden, errors.New("Запрос должен исходить из админки"))
				return
			}
		}
		next(w, r)
	}
}

func uiAsset(w http.ResponseWriter, name, contentType string) {
	data, err := assets.ReadFile("ui/" + name)
	if err != nil {
		http.Error(w, "Админка недоступна", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(data)
}

func (c *controller) inventoryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if c.readOnly() || c.vipWriteAddress() != "" {
		return context.WithTimeout(ctx, 8*time.Second)
	}
	return context.WithCancel(ctx)
}

func (c *controller) routes(mux *http.ServeMux) {
	c.clusterRoutes(mux)
	mux.HandleFunc("GET /ha/ready", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /ha/health", func(w http.ResponseWriter, r *http.Request) {
		if !c.readOnly() {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /{$}", c.admin(func(w http.ResponseWriter, _ *http.Request) {
		uiAsset(w, "index.html", "text/html; charset=utf-8")
	}))
	mux.HandleFunc("GET /ui/app.js", c.admin(func(w http.ResponseWriter, _ *http.Request) {
		uiAsset(w, "app.js", "text/javascript; charset=utf-8")
	}))
	mux.HandleFunc("GET /ui/style.css", c.admin(func(w http.ResponseWriter, _ *http.Request) {
		uiAsset(w, "style.css", "text/css; charset=utf-8")
	}))
	mux.HandleFunc("GET /api/hosts", c.admin(func(w http.ResponseWriter, r *http.Request) {
		type publicHost struct {
			ID       string `json:"id"`
			Label    string `json:"label"`
			Kind     string `json:"kind"`
			Local    bool   `json:"local,omitempty"`
			ReadOnly bool   `json:"read_only,omitempty"`
		}
		registered := c.registeredHosts()
		hosts := make([]publicHost, 0, len(registered))
		vip := c.vipWriteAddress()
		readOnly := c.readOnly() || (vip != "" && !c.fromWritableVIP(r))
		if vip != "" && !readOnly {
			ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
			defer cancel()
			readOnly = c.verifyVIPLeader(ctx) != nil
		}
		for _, h := range registered {
			hosts = append(hosts, publicHost{h.ID, h.Label, h.Kind, h.Transport == "local", readOnly || c.standbyReadOnly(h.ID)})
		}
		response := map[string]any{"hosts": hosts, "read_only": readOnly, "cluster_writes": vip != ""}
		if pair := c.clusterConfig(); len(pair.Hosts) > 0 {
			response["cluster"] = pair
		}
		replyJSON(w, http.StatusOK, response)
	}))
	mux.HandleFunc("GET /api/hosts/{id}/inventory", c.admin(func(w http.ResponseWriter, r *http.Request) {
		h, ok := c.lookupHost(r.PathValue("id"))
		if !ok {
			replyError(w, http.StatusNotFound, errors.New("Хост не зарегистрирован"))
			return
		}
		result := make(map[string]any, 2)
		queries := []struct{ name, op string }{{"observer", "observer.inventory"}}
		if r.URL.Query().Get("view") != "observer" {
			queries = append(queries, struct{ name, op string }{"wireguard", "wg.inventory"},
				struct{ name, op string }{"mihomo", "mihomo.inventory"},
				struct{ name, op string }{"gateway", "gateway.inventory"})
		}
		ctx, cancel := c.inventoryContext(r.Context())
		defer cancel()
		for _, query := range queries {
			var data json.RawMessage
			if err := c.rpc(ctx, h, query.op, nil, &data); err != nil {
				result[query.name+"_error"] = err.Error()
			} else {
				result[query.name] = data
			}
		}
		replyJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("GET /api/jobs", c.admin(func(w http.ResponseWriter, r *http.Request) {
		jobs := c.visibleJobs(r.Context())
		if c.readOnly() || (c.vipWriteAddress() != "" && !c.fromWritableVIP(r)) {
			for i := range jobs {
				jobs[i].Rollbackable = false
			}
		}
		replyJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
	}))
	mux.HandleFunc("POST /api/plans", c.admin(func(w http.ResponseWriter, r *http.Request) {
		var req proposal
		if !readJSON(w, r, &req) {
			return
		}
		p, err := c.preview(r.Context(), req)
		if err != nil {
			replyError(w, http.StatusUnprocessableEntity, err)
			return
		}
		replyJSON(w, http.StatusCreated, p)
	}))
	mux.HandleFunc("POST /api/plans/{id}/apply", c.admin(func(w http.ResponseWriter, r *http.Request) {
		if !readJSON(w, r, &struct{}{}) {
			return
		}
		result, err := c.apply(r.PathValue("id"))
		if err != nil {
			replyError(w, http.StatusConflict, err)
			return
		}
		replyJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("POST /api/jobs/{id}/rollback", c.admin(func(w http.ResponseWriter, r *http.Request) {
		if !readJSON(w, r, &struct{}{}) {
			return
		}
		result, err := c.rollback(r.PathValue("id"))
		if err != nil {
			replyError(w, http.StatusConflict, err)
			return
		}
		replyJSON(w, http.StatusOK, result)
	}))
	mux.HandleFunc("POST /api/probe", c.admin(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Host     string `json:"host"`
			Provider string `json:"provider"`
			Domain   string `json:"domain"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		h, ok := c.lookupHost(req.Host)
		if !ok || !idPattern.MatchString(req.Provider) || !dnsName.MatchString(req.Domain) {
			replyError(w, http.StatusBadRequest, errors.New("Некорректные параметры проверки"))
			return
		}
		var result json.RawMessage
		if err := c.rpc(r.Context(), h, "mihomo.probe", map[string]any{"provider": req.Provider, "domain": req.Domain}, &result); err != nil {
			replyError(w, http.StatusUnprocessableEntity, err)
			return
		}
		replyJSON(w, http.StatusOK, result)
	}))
}

func security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data: blob:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

func run(filename string) error {
	cfg, err := privateConfig(filename)
	if err != nil {
		return err
	}
	if _, err := bcrypt.Cost([]byte(cfg.PasswordHash)); err != nil {
		return errors.New("administrator password must be a bcrypt hash")
	}
	record, err := openJournal(cfg.StateDir)
	if err != nil {
		return err
	}
	nxDir := filepath.Join(cfg.StateDir, "nx")
	if err := os.MkdirAll(nxDir, 0700); err != nil {
		return err
	}
	manifest, err := assets.ReadFile("nx-addon.json")
	if err != nil {
		return err
	}
	extension, err := addon.New(addon.Config{
		Manifest: manifest, DataDir: nxDir, Logf: func(string, ...any) {},
	}.FromEnv())
	if err != nil {
		return err
	}
	if extension.NewInstall() {
		if err := extension.NewInstallApplied(); err != nil {
			return err
		}
	}
	extension.OnEventErr(func(event addon.Event) error {
		if event.Event == "panel.addon_removed" {
			return extension.Forget()
		}
		return nil
	})
	mux := http.NewServeMux()
	extension.Mount(mux)
	controller := newController(cfg, record, callAgent)
	if err := controller.loadCluster(); err != nil {
		return err
	}
	controller.routes(mux)
	server := &http.Server{
		Addr: cfg.Listen, Handler: security(mux), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 9 * time.Minute, IdleTimeout: 45 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		<-ctx.Done()
		limit, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
		defer cancel()
		_ = server.Shutdown(limit)
	}()
	err = server.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	if errors.Is(err, http.ErrServerClosed) {
		<-closed
		return nil
	}
	return err
}

func hashPassword() error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 256))
	if err != nil {
		return err
	}
	password := strings.TrimSuffix(string(raw), "\n")
	if len(password) < 10 || len(password) > 72 || strings.ContainsAny(password, "\r\n\x00") {
		return errors.New("password must be 10 to 72 bytes, on one line")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	fmt.Println(string(hash))
	return nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println("0.1.14")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "fakeip-broker" {
		flags := flag.NewFlagSet("fakeip-broker", flag.ExitOnError)
		filename := flags.String("config", "/etc/nx-network-fakeip/config.json", "private Fake-IP broker configuration")
		check := flags.Bool("check", false, "validate configuration without listening")
		_ = flags.Parse(os.Args[2:])
		if flags.NArg() != 0 {
			log.Fatal("Unexpected Fake-IP broker arguments")
		}
		if err := runFakeIPBroker(*filename, *check); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "replica-update" {
		flags := flag.NewFlagSet("replica-update", flag.ExitOnError)
		filename := flags.String("config", "/etc/nx-network-admin/controller.json", "private controller config")
		version := flags.String("version", "", "signed release tag")
		_ = flags.Parse(os.Args[2:])
		if flags.NArg() != 0 {
			log.Fatal("Unexpected replica update arguments")
		}
		if err := updateReplica(*filename, *version, os.Stdin); err != nil {
			log.Fatal(err)
		}
		fmt.Println("Standby confirmed version", *version)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vip-gateway" {
		flags := flag.NewFlagSet("vip-gateway", flag.ExitOnError)
		filename := flags.String("config", "/etc/nx-network-vip/gateway.json", "private VIP gateway config")
		check := flags.Bool("check", false, "validate configuration and certificates without starting")
		_ = flags.Parse(os.Args[2:])
		if flags.NArg() != 0 {
			log.Fatal("Unexpected VIP gateway arguments")
		}
		if err := runVIPGateway(*filename, *check); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "observe" {
		flags := flag.NewFlagSet("observe", flag.ExitOnError)
		filename := flags.String("config", "/etc/nx-network-observer/observer.json", "private observer config")
		check := flags.Bool("check", false, "verify configuration and credentials without running")
		_ = flags.Parse(os.Args[2:])
		if *check {
			if err := observer.ValidateConfig(*filename); err != nil {
				log.Fatal(err)
			}
			return
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := observer.Run(ctx, *filename); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "hash-password" {
		if err := hashPassword(); err != nil {
			log.Fatal(err)
		}
		return
	}
	filename := flag.String("config", "/etc/nx-network-admin/controller.json", "private controller config")
	flag.Parse()
	if err := run(*filename); err != nil {
		log.Fatal(err)
	}
}
