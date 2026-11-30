"use strict";

const get = (id) => document.getElementById(id);
const sections = {
  wireguard: "WireGuard",
  mihomo: "Mihomo",
  "vpn-exits": "VPN-выходы",
  cluster: "Кластер",
  monitoring: "Мониторинг",
  jobs: "Журнал операций",
};
const operations = {
  "wg.peer": "Выдать профиль WireGuard",
  "wg.revoke": "Отозвать профиль WireGuard",
  "wg.interface": "Создать интерфейс WireGuard",
  gateway: "Направить WireGuard через Mihomo",
  "mihomo.install": "Установить Mihomo",
  "mihomo.rules": "Изменить правила Mihomo",
  "mihomo.domain": "Добавить домен",
  "mihomo.provider": "Создать список правил",
  "mihomo.subscription": "Управление VPN-подписками",
  "mihomo.fallback": "Настроить выходы",
  "mihomo.peer_exit": "VPN-выход клиента",
  "cluster.adopt": "Подключение готового кластера",
  "cluster.create": "Создание кластера",
};
const subscriptionActions = {
  upsert: "Сохранить VPN-подписку",
  delete: "Удалить VPN-подписку",
  refresh: "Обновить VPN-подписку",
  route: "Изменить маршрут",
  select: "Выбрать выход подписки",
  fallback: "Вернуть PROXY",
  automatic: "Включить автопереключение",
};
const subscriptionRoutes = {
  direct: "Напрямую",
  vpn: "Через VPN",
};
const subscriptionGroupRoutes = {
  direct: "Скрыты в группах",
  vpn: "Доступны в группах",
};
const subscriptionNamePattern = "[A-Za-z0-9][A-Za-z0-9_.\\-]{0,63}";
const subscriptionName = new RegExp("^" + subscriptionNamePattern + "$");
const statuses = {
  done: ["Применено", "ok"],
  rolled_back: ["Откат выполнен", "warn"],
  rollback_failed: ["Ошибка отката", "error"],
  failed: ["Ошибка", "error"],
  unknown: ["Требуется проверка", "warn"],
  resolved: ["Сверено оператором", "ok"],
  applying: ["Применяется", "warn"],
  rolling_back: ["Откатывается", "warn"],
};
const dateTime = new Intl.DateTimeFormat("ru-RU", { dateStyle: "medium", timeStyle: "short" });
const shortTime = new Intl.DateTimeFormat("ru-RU", { timeStyle: "short" });
const observationTime = new Intl.DateTimeFormat("ru-RU", { dateStyle: "medium", timeStyle: "medium" });
const number = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 1 });
const observerRefreshMs = 5000;
const observerRequestTimeoutMs = 8000;
const vipFreshnessMs = 15000;
const exitFreshnessMs = 90000;
const exitStatuses = {
  up: ["Доступен", "ok"],
  down: ["Недоступен", "error"],
  unknown: ["Неизвестно", "warn"],
};
const observerEvents = {
  vip_acquired: ["VIP появился", "ok"],
  vip_lost: ["VIP ушёл с узла", "warn"],
  exit_down: ["Отказ выхода", "error"],
  exit_recovered: ["Выход восстановлен", "ok"],
};
const telegramDelivery = {
  sent: ["Отправлено в Telegram", "ok"],
  failed: ["Ошибка отправки в Telegram", "error"],
  pending: ["Ожидает отправки в Telegram", "warn"],
};
const clusterModes = {
  adopt: {
    label: "Подключение готового кластера",
    help: "Аддон проверит владельца VIP и включит выбранный доступ. Настройки Keepalived и WireGuard сохранятся.",
  },
  create: {
    label: "Создание кластера с новым VIP",
    help: "Укажите свободный IPv4 в подсети обеих машин. Подойдёт настроенный на обеих машинах WireGuard или интерфейс wg-nx, созданный через аддон для переноса на резерв.",
  },
};
const clusterStatuses = {
  ready: ["VIP назначен", "ok"],
  degraded: ["Доступен один узел", "warn"],
  double_owner: ["VIP на двух узлах", "error"],
  no_owner: ["VIP отсутствует", "error"],
  unknown: ["Владелец VIP неизвестен", "warn"],
};
const state = {
  hosts: [],
  readOnly: null,
  clusterWrites: false,
  cluster: null,
  inventory: new Map(),
  observers: new Map(),
  observerRequest: null,
  jobs: [],
  loading: false,
  loaded: false,
  jobsLoaded: false,
  jobError: "",
  operation: "",
  plan: null,
  receipt: null,
  probePending: false,
  editorPending: false,
  rollbackPending: false,
  clusterStatus: null,
  clusterStatusPending: false,
  clusterPending: false,
  clusterKey: null,
  clusterPlan: null,
  clusterPlanTimer: null,
};
const missing = "—";

function element(tag, className, value) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (value !== undefined) item.textContent = String(value);
  return item;
}

function button(label, action, className = "button quiet compact") {
  const item = element("button", className, label);
  item.type = "button";
  item.addEventListener("click", action);
  return item;
}

function tag(label, tone = "") {
  return element("span", tone ? "tag " + tone : "tag", label);
}

function empty(message) {
  return element("p", "empty", message);
}

function notice(id, message = "") {
  const item = get(id);
  item.textContent = message;
  item.hidden = !message;
}

function errorText(error) {
  return error instanceof Error ? error.message : String(error);
}

async function api(path, body, signal) {
  const headers = { Accept: "application/json" };
  const options = { headers, credentials: "same-origin", cache: "no-store", signal };
  if (body !== undefined) {
    if (state.readOnly !== false) throw new Error("Аддон работает в режиме чтения.");
    options.method = "POST";
    headers["Content-Type"] = "application/json";
    headers["X-NX-Network-Admin"] = "1";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (response.status === 401) throw new Error("Требуется вход в панель.");
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = typeof data?.error === "string" ? data.error : "";
    throw new Error(detail || "Запрос завершился ошибкой (HTTP " + response.status + ").");
  }
  if (!data || typeof data !== "object") throw new Error("Ответ сервера не удалось прочитать.");
  return data;
}

function values(items) {
  return Array.isArray(items) ? items : [];
}

function subscriptionPublicText(value) {
  return typeof value === "string" && !/:\/\//u.test(value) ? value : "";
}

function subscriptionInventory(data) {
  if (!data.mihomo) return data;
  data.mihomo.subscriptions = values(data.mihomo.subscriptions)
    .filter((item) => typeof item?.name === "string" && subscriptionName.test(item.name))
    .map(({ name, exits, exit_count }) => ({
      name,
      exits: values(exits).map(subscriptionPublicText).filter(Boolean),
      exit_count: Number.isInteger(exit_count) && exit_count >= 0 ? exit_count : null,
    }));
  return data;
}

function publicJob(job) {
  if (job.kind !== "mihomo.subscription") return job;
  const { id, kind, status, created_at, summary, detail, rollbackable } = job;
  return {
    id, kind, created_at, rollbackable,
    status: Object.hasOwn(statuses, status) ? status : "unknown",
    summary: subscriptionPublicText(summary) || operations[kind],
    detail: subscriptionPublicText(detail),
  };
}

function inventory(host) {
  return state.inventory.get(host) || {};
}

function hostName(id) {
  return state.hosts.find((host) => host.id === id)?.label || id || missing;
}

function hostsInDisplayOrder(items) {
  const order = new Map(values(state.cluster?.hosts).map((id, index) => [id, index]));
  const rank = (item) => order.get(typeof item === "string" ? item : item?.id ?? item?.host) ?? order.size;
  return [...values(items)].sort((left, right) => rank(left) - rank(right));
}

function splitList(value) {
  return String(value || "").split(/[\s,]+/u).filter(Boolean);
}

function splitRules(value) {
  return String(value || "").split(/\r?\n/u).map((rule) => rule.trim()).filter(Boolean);
}

function formatDate(value, formatter = dateTime) {
  if (value === undefined || value === null || value === "" || value === 0 || value === "0") return missing;
  let date = new Date(value);
  if (typeof value === "number" || /^\d+$/u.test(String(value))) {
    const epoch = Number(value);
    date = new Date(epoch < 1e12 ? epoch * 1000 : epoch);
  }
  return Number.isFinite(date.valueOf()) ? formatter.format(date) : missing;
}

function formatBytes(value) {
  const bytes = Number(value);
  if (value == null || value === "" || !Number.isFinite(bytes) || bytes < 0) return missing;
  const scale = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ"];
  const index = bytes ? Math.min(Math.max(0, Math.floor(Math.log(bytes) / Math.log(1024))), scale.length - 1) : 0;
  return number.format(bytes / 1024 ** index) + " " + scale[index];
}

function formatScalar(value) {
  if (value === null || value === undefined || value === "") return missing;
  if (typeof value === "boolean") return value ? "Да" : "Нет";
  if (Array.isArray(value) && value.every((item) => typeof item !== "object")) return value.join(", ") || missing;
  if (typeof value === "object") return JSON.stringify(value, null, 2);
  return String(value);
}

function selectOptions(select, choices, first) {
  const previous = select.value;
  select.replaceChildren();
  if (first) select.append(new Option(first, ""));
  for (const [value, label] of choices) select.append(new Option(label, value));
  if ([...select.options].some((option) => option.value === previous)) select.value = previous;
}

function renderShell() {
  const hash = location.hash.slice(1);
  if (hash === "main") return;
  const section = Object.hasOwn(sections, hash) ? hash : "wireguard";
  for (const [name, label] of Object.entries(sections)) {
    const selected = section === name;
    get("view-" + name).hidden = !selected;
    const link = document.querySelector('[data-section="' + name + '"]');
    if (selected) {
      link.setAttribute("aria-current", "page");
      get("location-label").textContent = label;
      document.title = label + " · NX Network Admin";
    } else {
      link.removeAttribute("aria-current");
    }
  }
  syncMonitoring();
  if (section === "cluster") void refreshCluster();
}

function renderCluster() {
  const status = state.clusterStatus;
  const board = get("cluster-status");
  get("start-cluster").hidden = state.readOnly !== false || status?.read_only === true || status?.configured !== false;
  if (status?.configured !== true) {
    const heading = state.clusterStatusPending ? "Получаем состояние…" : status ? "Резервный узел ещё не подключён" : "Состояние кластера недоступно";
    board.replaceChildren(element("h2", "", heading));
    return;
  }

  const [caption, tone] = clusterStatuses[status.status] ?? clusterStatuses.unknown;
  const heading = element("header", "cluster-summary-heading");
  heading.append(element("h2", "", "Кластер подключён"), tag(caption, tone));
  board.replaceChildren(heading, detailList([
    ["VIP", status.vip && element("code", "", status.vip)],
    ["Адрес входа в NX", status.admin_url && element("code", "", status.admin_url)],
    ["SHA-256 сертификата VIP", status.vip_fingerprint && element("code", "", status.vip_fingerprint)],
    [status.status === "degraded" ? "VIP виден на узле" : "Владелец VIP", status.owner && hostName(status.owner)],
    ["Узлы", values(status.hosts).map(hostName)],
    ["Нет ответа от", values(status.unreachable).map(hostName).join(", ")],
    ["Интерфейс WireGuard", status.interface],
    ["Режим", clusterModes[status.mode]?.label],
    ["Доступ к резервному узлу", status.standby_read_only === true ? "Только чтение" : null],
  ]));
}

async function refreshCluster(quiet = false) {
  if (state.clusterStatusPending) return;
  state.clusterStatusPending = true;
  let changed = true;
  if (!quiet) {
    get("start-cluster").disabled = true;
    notice("cluster-status-error");
    renderCluster();
  }
  try {
    const status = await api("/api/cluster", undefined, AbortSignal.timeout(20000));
    changed = JSON.stringify(state.clusterStatus) !== JSON.stringify(status);
    state.clusterStatus = status;
    notice("cluster-status-error");
  } catch (error) {
    if (state.clusterStatus?.configured) {
      state.clusterStatus = { ...state.clusterStatus, owner: "", status: "unknown" };
    } else {
      state.clusterStatus = null;
    }
    notice("cluster-status-error", error.name === "TimeoutError" ? "Проверка владельца VIP заняла больше 20 секунд." : errorText(error));
  } finally {
    state.clusterStatusPending = false;
    get("start-cluster").disabled = false;
    if (!quiet || changed) renderCluster();
  }
}

function syncCluster() {
  if (state.clusterStatus?.configured && !get("view-cluster").hidden && !document.hidden && !get("cluster-editor").open) {
    void refreshCluster(true);
  }
}

function clusterField(name) {
  return get("cluster-form").elements.namedItem(name);
}

function updateClusterMode() {
  const mode = clusterField("mode").value;
  const create = mode === "create";
  const vipAdmin = clusterField("admin_vip").checked;
  get("cluster-admin-vip-label").textContent = create ?
    "Общий HTTPS-вход в режиме чтения" : "Общий HTTPS-вход и управление через VIP";
  get("cluster-adopt-fakeip").hidden = create || !vipAdmin;
  clusterField("sync_fake_ip").disabled = create || !vipAdmin;
  get("cluster-mode-help").textContent = clusterModes[mode].help;
  get("cluster-vrid-field").hidden = !create;
  clusterField("vrid").disabled = !create;
  get("cluster-create-options").hidden = !create;
  clusterField("copy_mihomo").disabled = !create;
  get("cluster-primary-ssh-field").hidden = !vipAdmin;
  clusterField("primary_ssh_port").disabled = !vipAdmin;
}

function updateClusterConfirmation() {
  get("cluster-preview-button").disabled = state.clusterPending || !state.clusterKey || !get("cluster-confirm-key").checked;
}

function resetClusterKey() {
  state.clusterKey = null;
  get("cluster-key-panel").hidden = true;
  get("cluster-fingerprint").textContent = "";
  get("cluster-confirm-key").checked = false;
  updateClusterConfirmation();
}

function clusterAddress() {
  return { address: clusterField("address").value.trim(), port: Number(clusterField("port").value) };
}

async function readClusterKey() {
  if (state.clusterPending) return;
  if (!clusterField("address").reportValidity() || !clusterField("port").reportValidity()) return;
  const target = clusterAddress();
  state.clusterPending = true;
  resetClusterKey();
  notice("cluster-preview-error");
  setBusy("cluster-probe-key", true, "Получаем отпечаток…");
  try {
    const result = await api("/api/cluster/host-key", target);
    const current = clusterAddress();
    if (current.address !== target.address || current.port !== target.port) return;
    if (typeof result.host_key !== "string" || typeof result.fingerprint !== "string" || !result.fingerprint.startsWith("SHA256:")) {
      throw new Error("Сервер не вернул отпечаток SSH.");
    }
    state.clusterKey = { ...target, key: result.host_key };
    get("cluster-fingerprint").textContent = result.fingerprint;
    get("cluster-key-panel").hidden = false;
    get("cluster-confirm-key").focus();
  } catch (error) {
    notice("cluster-preview-error", errorText(error));
  } finally {
    state.clusterPending = false;
    setBusy("cluster-probe-key", false);
    updateClusterConfirmation();
  }
}

function clearClusterPlan() {
  state.clusterPlan = null;
  clearTimeout(state.clusterPlanTimer);
  state.clusterPlanTimer = null;
}

function showClusterForm() {
  clearClusterPlan();
  get("cluster-preview").hidden = true;
  get("cluster-form").hidden = false;
  notice("cluster-preview-error");
  notice("cluster-apply-error");
}

function openClusterWizard() {
  if (state.readOnly !== false || state.clusterStatus?.read_only === true || state.clusterStatus?.configured !== false) return;
  get("cluster-form").reset();
  const local = state.hosts.find((host) => host.local === true);
  const interfaces = values(inventory(local?.id).wireguard?.interfaces);
  if (interfaces.length === 1 && typeof interfaces[0].name === "string") {
    clusterField("interface").value = interfaces[0].name;
  }
  resetClusterKey();
  updateClusterMode();
  showClusterForm();
  get("cluster-editor").showModal();
}

function showClusterPlan(plan) {
  const mode = clusterModes[plan.mode];
  const expires = Date.parse(plan.expires_at);
  if (typeof plan.id !== "string" || !plan.id || !mode || !Number.isFinite(expires) || expires <= Date.now()) {
    throw new Error("Сервер не вернул действующий план.");
  }
  state.clusterPlan = { id: plan.id, expires };
  const summary = detailList([
    ["Режим", mode.label],
    ["Машина с аддоном", plan.primary_address],
    ["Вторая машина", plan.address],
    ["VIP", plan.vip],
    ["Адрес входа в NX", plan.admin_url && element("code", "", plan.admin_url)],
    ["Владелец VIP", plan.owner ? (plan.owner === "standby" ? "Вторая машина" : hostName(plan.owner)) : null],
    ["Интерфейс WireGuard", plan.interface],
    ["Идентификатор VRRP", plan.mode === "create" ? plan.vrid : null],
  ]);
  const steps = values(plan.steps).filter((step) => typeof step === "string");
  const actions = element("ol", "cluster-steps");
  actions.append(...steps.map((step) => element("li", "", step)));
  const detail = get("cluster-preview-details");
  detail.replaceChildren(summary);
  if (actions.childElementCount) detail.append(actions);
  get("cluster-plan-deadline").textContent = "Подтвердите до " + formatDate(expires, observationTime) + ".";
  setBusy("cluster-apply-button", false);
  get("cluster-form").hidden = true;
  get("cluster-preview").hidden = false;
  get("cluster-preview-heading").focus();
  state.clusterPlanTimer = setTimeout(() => {
    if (state.clusterPending || state.clusterPlan?.id !== plan.id) return;
    clearClusterPlan();
    get("cluster-apply-button").disabled = true;
    notice("cluster-apply-error", "Срок действия плана истёк. Вернитесь к форме и повторите проверку.");
  }, expires - Date.now());
}

async function previewCluster(event) {
  event.preventDefault();
  if (state.clusterPending || !state.clusterKey || !get("cluster-confirm-key").checked) return;
  const target = clusterAddress();
  if (target.address !== state.clusterKey.address || target.port !== state.clusterKey.port) {
    resetClusterKey();
    return;
  }
  const file = clusterField("private_key").files[0];
  if (!file || file.size === 0 || file.size > 16384) {
    notice("cluster-preview-error", "Выберите файл приватного SSH-ключа размером до 16 КиБ.");
    return;
  }
  const mode = clusterField("mode").value;
  const request = {
    ...target,
    mode,
    user: clusterField("user").value.trim(),
    host_key: state.clusterKey.key,
    primary_address: clusterField("primary_address").value.trim(),
    vip: clusterField("vip").value.trim(),
    interface: clusterField("interface").value.trim(),
  };
  if (mode === "create") {
    request.vrid = Number(clusterField("vrid").value);
    request.copy_mihomo = clusterField("copy_mihomo").checked;
  }
  request.admin_vip = clusterField("admin_vip").checked;
  if (request.admin_vip) {
    request.primary_ssh_port = Number(clusterField("primary_ssh_port").value);
    if (mode === "adopt") request.sync_fake_ip = clusterField("sync_fake_ip").checked;
  }
  state.clusterPending = true;
  clusterField("private_key").value = "";
  notice("cluster-preview-error");
  setBusy("cluster-preview-button", true, "Проверяем…");
  get("cluster-probe-key").disabled = true;
  for (const group of get("cluster-form").querySelectorAll("fieldset")) group.disabled = true;
  try {
    request.private_key = await file.text();
    const pending = api("/api/cluster/preview", request);
    delete request.private_key;
    const plan = await pending;
    if (get("cluster-editor").open) showClusterPlan(plan);
  } catch (error) {
    notice("cluster-preview-error", errorText(error));
  } finally {
    state.clusterPending = false;
    for (const group of get("cluster-form").querySelectorAll("fieldset")) group.disabled = false;
    get("cluster-probe-key").disabled = false;
    setBusy("cluster-preview-button", false);
    updateClusterConfirmation();
  }
}

async function applyCluster() {
  if (state.clusterPending || !state.clusterPlan || state.clusterPlan.expires <= Date.now()) return;
  const { id } = state.clusterPlan;
  clearClusterPlan();
  state.clusterPending = true;
  get("cluster-back").disabled = true;
  setBusy("cluster-apply-button", true, "Подключаем…");
  notice("cluster-apply-error");
  try {
    state.clusterStatus = await api("/api/cluster/apply", { id });
    get("cluster-editor").close();
    renderCluster();
    void refresh();
  } catch (error) {
    notice("cluster-apply-error", errorText(error));
    void refresh();
  } finally {
    state.clusterPending = false;
    get("cluster-back").disabled = false;
    setBusy("cluster-apply-button", false);
    get("cluster-apply-button").disabled = true;
  }
}

function renderHosts() {
  const items = state.hosts.map((host) => {
    const data = inventory(host.id);
    const wireguard = data.wireguard;
    const card = element("article", wireguard ? "host-card" : "host-card unavailable");
    const head = element("div", "host-head");
    head.append(element("h3", "", host.label || host.id));
    if (host.read_only === true) head.append(tag("Только чтение"));
    if (wireguard?.vip_owner === true || wireguard?.vip_owner === host.id) head.append(tag("Владелец VIP", "ok"));
    if (!wireguard && state.loaded) head.append(tag("WireGuard недоступен", "warn"));
    card.append(head);

    const caption = element("div", "host-caption");
    if (host.kind) caption.append(element("span", "mono", host.kind));
    const interfaces = values(wireguard?.interfaces);
    for (const device of interfaces) {
      const details = element("details", "host-interface");
      details.append(element("summary", "mono", device.name || missing));
      const fields = element("div", "interface-detail");
      if (data.gateway?.interface === device.name) {
        fields.append(tag(data.gateway.enabled ? "Маршрут через Mihomo" : "Шлюз Mihomo недоступен", data.gateway.enabled ? "ok" : "warn"));
        const setup = data.gateway.bootstrap;
        if (setup?.endpoint) fields.append(element("p", "", "Endpoint " + setup.endpoint));
        if (setup?.dns_address) fields.append(element("p", "", "DNS WireGuard " + setup.dns_address));
        if (setup?.lan_address) {
          fields.append(element("p", "", "DNS для LAN " + setup.lan_address));
          fields.append(element("p", "", "Маршрут на роутере " + setup.fake_ip_range + " через " + setup.lan_address));
        }
      }
      fields.append(element("p", "", "Адреса " + formatScalar(device.addresses)));
      fields.append(element("p", "", "UDP-порт " + formatScalar(device.port)));
      if (device.public_key) fields.append(element("p", "mono", device.public_key));
      if (device.revision) fields.append(element("p", "mono", "rev " + device.revision));
      details.append(fields);
      caption.append(details);
    }
    if (wireguard && !interfaces.length) caption.append(element("span", "", "Интерфейсов нет"));
    if (data.error || data.wireguard_error) caption.append(element("span", "", data.error || data.wireguard_error));
    card.append(caption);
    return card;
  });
  get("host-strip").replaceChildren(...(items.length ? items : [empty(state.loaded ? "В реестре нет подключённых узлов." : "Загрузка узлов…")]));
}

function observationDate(value) {
  return typeof value === "string" ? Date.parse(value) : NaN;
}

function observationTimestamp(value) {
  const date = observationDate(value);
  if (!Number.isFinite(date)) return element("span", "", missing);
  const time = element("time", "", observationTime.format(date));
  time.dateTime = new Date(date).toISOString();
  return time;
}

function observationFresh(value, now, threshold) {
  return Math.abs(now - observationDate(value)) <= threshold;
}

function observerResult(data, previous) {
  if (data.observer && typeof data.observer === "object" && !Array.isArray(data.observer)) {
    return { data: data.observer, error: false };
  }
  if (data.observer_error || data.error) return { data: previous?.data, error: true };
  return {};
}

function monitoredNode(id, now) {
  const entry = state.observers.get(id) || {};
  const { data, error } = entry;
  return { id, data, error, fresh: !error && observationFresh(data?.checked_at, now, vipFreshnessMs) };
}

function vipStatus(nodes, addresses) {
  const owners = nodes.filter(({ data, fresh }) => fresh && data.vip_owner === "local");
  const freshAddresses = new Set(nodes.filter(({ data, fresh }) => fresh && data.vip).map(({ data }) => data.vip));
  if (freshAddresses.size > 1) return ["Узлы сообщают разные адреса VIP", "error"];
  if (owners.length > 1) return ["Двойной владелец VIP", "error", owners.map(({ id }) => hostName(id)).join(", ")];
  const candidate = owners.length ? "VIP виден на узле " + hostName(owners[0].id) + "." : "";
  if (nodes.some(({ data, error, fresh }) => data && !error && !fresh)) {
    return ["Данные о владельце VIP устарели", "warn", candidate];
  }
  if (!addresses.length || nodes.some(({ data, fresh }) => !fresh || !data.vip || !["local", "not_local"].includes(data.vip_owner))) {
    return ["Владелец VIP неизвестен", "warn", candidate];
  }
  if (!owners.length) return ["VIP отсутствует на узлах", "error"];
  return ["Владелец подтверждён", "ok", hostName(owners[0].id)];
}

function renderVIP(nodes) {
  const addresses = [...new Set(nodes.map(({ data }) => data?.vip).filter((vip) => typeof vip === "string" && vip))];
  const [label, tone, description] = vipStatus(nodes, addresses);
  const card = element("div", "observer-vip " + tone);
  const address = element("div", "observer-vip-address");
  address.append(element("span", "observer-label", "Виртуальный IP"), element("strong", "mono", addresses.join(" / ") || missing));
  const status = element("div", "observer-vip-status");
  status.append(element("p", "", label));
  if (description) status.append(element("span", "muted", description));
  card.append(address, status);
  return card;
}

function renderObserverNode(node, now) {
  const { id, data, error, fresh } = node;
  const card = element("section", "observer-node");
  const heading = element("div", "observer-node-head");
  heading.append(element("h3", "", hostName(id)));
  const stateTag = error ? tag("Ошибка чтения", "warn")
    : !data ? tag("Нет данных")
      : fresh ? tag("Данные получены", "ok") : tag("Данные устарели", "warn");
  heading.append(stateTag);
  card.append(heading);
  if (!data) return card;

  card.append(detailList([
    ["Последняя проверка", observationTimestamp(data.checked_at)],
    ["VIP на узле", fresh && data.vip_owner === "local" ? tag("Есть", "ok")
      : fresh && data.vip_owner === "not_local" ? tag("Отсутствует") : tag("Неизвестно", "warn")],
  ]));
  const exits = values(data.exits).filter((exit) => typeof exit?.name === "string" && exit.name);
  if (!exits.length) {
    card.append(element("p", "observer-muted", "Нет наблюдаемых выходов."));
    return card;
  }
  const list = element("ul", "observer-list");
  for (const exit of exits) {
    const checked = Number.isFinite(observationDate(exit.checked_at));
    const current = checked && observationFresh(exit.checked_at, now, exitFreshnessMs);
    const [label, tone] = !checked ? ["Ожидает проверки", ""]
      : !current ? ["Данные устарели", "warn"]
        : Object.hasOwn(exitStatuses, exit.status) ? exitStatuses[exit.status] : exitStatuses.unknown;
    const row = element("li", "observer-exit");
    const title = element("div", "observer-exit-title");
    title.append(element("span", "", exit.name), tag(label, tone));
    const meta = element("div", "observer-meta");
    if (checked) meta.append(observationTimestamp(exit.checked_at));
    if (current && exit.status === "up" && Number.isFinite(exit.delay_ms) && exit.delay_ms >= 0) {
      meta.append(element("span", "", number.format(exit.delay_ms) + " мс"));
    }
    row.append(title);
    if (meta.childElementCount) row.append(meta);
    list.append(row);
  }
  card.append(list);
  return card;
}

function renderObserverEvents(nodes) {
  const events = nodes.flatMap(({ id, data }) => values(data?.events)
    .filter((event) => event && Number.isFinite(observationDate(event.at)))
    .map((event) => ({ ...event, host: id })));
  events.sort((left, right) => observationDate(right.at) - observationDate(left.at));
  if (!events.length) return empty("Оповещений пока нет.");
  const list = element("ol", "observer-list observer-event-list");
  for (const event of events.slice(0, 12)) {
    const [label, tone] = Object.hasOwn(observerEvents, event.kind) ? observerEvents[event.kind] : ["Событие", ""];
    const row = element("li", "observer-event");
    const heading = element("div", "observer-event-head");
    heading.append(tag(label, tone), observationTimestamp(event.at));
    row.append(heading);
    if (typeof event.message === "string" && event.message) row.append(element("p", "", event.message));
    const meta = element("div", "observer-meta");
    meta.append(element("span", "", hostName(event.host)));
    if (Object.hasOwn(telegramDelivery, event.delivery)) meta.append(tag(...telegramDelivery[event.delivery]));
    row.append(meta);
    list.append(row);
  }
  return list;
}

function renderMonitoring() {
  const now = Date.now();
  const nodes = state.hosts.map(({ id }) => monitoredNode(id, now));
  const groups = new Map();
  if (state.cluster) {
    groups.set("cluster", state.cluster.hosts.map((id) => monitoredNode(id, now)));
  } else {
    for (const node of nodes) {
      const vip = node.data?.vip;
      if (typeof vip !== "string" || !vip) continue;
      if (!groups.has(vip)) groups.set(vip, []);
      groups.get(vip).push(node);
    }
  }
  get("observer-vips").replaceChildren(...[...groups.values()].map(renderVIP));
  const nodeContent = nodes.map((node) => renderObserverNode(node, now));
  if (!nodes.length) {
    nodeContent.push(empty(state.loaded ? "В реестре нет подключённых узлов." : "Загрузка состояния узлов…"));
  } else if (!nodes.some(({ data, error }) => data || error)) {
    nodeContent.unshift(element("p", "observer-muted", "Данные мониторинга недоступны"));
  }
  get("observer-nodes").replaceChildren(...nodeContent);
  get("observer-events").replaceChildren(renderObserverEvents(nodes));
}

function monitoringVisible() {
  return !get("view-monitoring").hidden && !document.hidden;
}

async function refreshObservers() {
  if (state.loading || state.observerRequest || !state.hosts.length) return;
  const controller = new AbortController();
  state.observerRequest = controller;
  const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(observerRequestTimeoutMs)]);
  const hosts = state.hosts;
  try {
    const entries = await Promise.all(hosts.map(async ({ id }) => {
      try {
        const data = await api("/api/hosts/" + encodeURIComponent(id) + "/inventory?view=observer", undefined, signal);
        return [id, observerResult(data, state.observers.get(id))];
      } catch {
        return [id, observerResult({ error: true }, state.observers.get(id))];
      }
    }));
    if (!controller.signal.aborted) {
      state.observers = new Map(entries);
      renderMonitoring();
    }
  } finally {
    state.observerRequest = null;
  }
}

function syncMonitoring() {
  if (!monitoringVisible()) {
    state.observerRequest?.abort();
    return;
  }
  renderMonitoring();
  void refreshObservers();
}

function peerRows() {
  const peers = new Map();
  for (const host of state.hosts) {
    for (const device of values(inventory(host.id).wireguard?.interfaces)) {
      for (const peer of values(device.peers)) {
        if (!peer.public_key) continue;
        const id = device.name + "\u0000" + peer.public_key;
        if (!peers.has(id)) {
          peers.set(id, {
            interface: device.name,
            publicKey: peer.public_key,
            names: new Set(),
            addresses: new Set(),
            nodes: new Map(),
          });
        }
        const row = peers.get(id);
        if (peer.name) row.names.add(peer.name);
        for (const address of values(peer.allowed_ips)) row.addresses.add(address);
        row.nodes.set(host.id, peer);
      }
    }
  }
  return [...peers.values()].sort((a, b) => {
    const left = [...a.names][0] || [...a.addresses][0] || a.publicKey;
    const right = [...b.names][0] || [...b.addresses][0] || b.publicKey;
    return left.localeCompare(right, "ru", { numeric: true });
  });
}

function makeTable(headers, label) {
  const scroll = element("div", "table-scroll");
  scroll.tabIndex = 0;
  scroll.setAttribute("role", "region");
  scroll.setAttribute("aria-label", label);
  const table = element("table");
  const head = table.createTHead().insertRow();
  for (const text of headers) {
    const cell = element("th", "", text);
    cell.scope = "col";
    head.append(cell);
  }
  scroll.append(table);
  return [scroll, table.createTBody()];
}

function nodeCell(host, row) {
  const cell = element("td", "node-cell");
  const wireguard = inventory(host.id).wireguard;
  const device = values(wireguard?.interfaces).find((item) => item.name === row.interface);
  const peer = row.nodes.get(host.id);
  if (!device || !peer) {
    cell.append(tag(!wireguard ? "Нет данных" : device ? "Клиент отсутствует" : "Нет интерфейса"));
    return cell;
  }

  const flags = element("div", "node-line");
  flags.append(tag(peer.configured ? "В конфиге" : "Вне конфига", peer.configured ? "ok" : "warn"));
  flags.append(tag(peer.runtime ? "В runtime" : "Вне runtime", peer.runtime ? "ok" : peer.configured ? "warn" : ""));
  cell.append(flags);
  if (peer.runtime) {
    const details = element("div", "node-details");
    details.append(element("span", "", "Handshake " + formatDate(peer.handshake)));
    details.append(element("span", "mono", "↓ " + formatBytes(peer.rx) + " · ↑ " + formatBytes(peer.tx)));
    cell.append(details);
  }
  return cell;
}

function peerRoute(id, peer) {
  return values(inventory(id).mihomo?.peer_routes?.peers).find((route) =>
    route?.interface === peer.interface && route?.public_key === peer.publicKey);
}

function peerRouteAddresses(route) {
  return [...values(route?.addresses)].sort().join(",");
}

function samePeerRoute(left, right) {
  return Boolean(left && right && left.mode === right.mode && (left.exit || "") === (right.exit || "") &&
    peerRouteAddresses(left) === peerRouteAddresses(right));
}

function peerExitName(exit) {
  return subscriptionPublicText(exit) || "По правилам Mihomo";
}

function peerExitIndicator(route) {
  if (!route || !["default", "managed", "legacy", "conflict"].includes(route.mode)) return tag("Нет данных");
  if (route.mode === "conflict") return tag("Конфликт правил", "warn");
  const name = route.mode === "default" ? "" : subscriptionPublicText(route.exit);
  const caption = element("span", "peer-exit-caption");
  if (route.mode === "legacy") {
    if (name) caption.append(element("code", "", name));
    caption.append(tag("Существующее правило"));
  } else {
    caption.append(name ? element("code", "", name) : element("span", "", peerExitName("")));
  }
  return caption;
}

function peerExitCell(peer, hosts) {
  const cell = element("td", "peer-exit-cell");
  const { cluster } = state;
  const pair = cluster?.interface === peer.interface && values(cluster?.hosts).some((id) => peer.nodes.has(id)) ?
    cluster.hosts : [];
  const sources = hosts.filter((host) => peer.nodes.has(host.id) || pair.includes(host.id));
  const rows = sources.map((host) => peerRoute(host.id, peer));
  if (rows.length > 1 && !rows.every((route) => samePeerRoute(route, rows[0]))) {
    const list = element("div", "peer-exit-nodes");
    rows.forEach((route, index) => {
      const host = sources[index];
      const record = element("div", "peer-exit-node");
      record.append(element("span", "muted", hostName(host.id)),
        peer.nodes.has(host.id) ? peerExitIndicator(route) : tag("Клиент отсутствует"));
      list.append(record);
    });
    if (rows.every(Boolean) && !rows.every((route) => peerRouteAddresses(route) === peerRouteAddresses(rows[0]))) {
      list.append(tag("Адреса клиента различаются", "warn"));
    }
    cell.append(list);
  } else {
    cell.append(peerExitIndicator(rows[0]));
  }
  if (peerExitChoices(peer).length) {
    const control = button("Выбрать выход", () => openOperation("mihomo.peer_exit", "", peer));
    control.setAttribute("aria-label", "Выбрать VPN-выход для " + ([...peer.names][0] || [...peer.addresses][0] || peer.publicKey));
    cell.append(control);
  }
  return cell;
}

function renderPeers() {
  const filter = get("interface-filter");
  const interfaces = new Set(state.hosts.flatMap((host) => values(inventory(host.id).wireguard?.interfaces).map((device) => device.name)));
  interfaces.delete(undefined);
  selectOptions(filter, [...interfaces].sort().map((name) => [name, name]), "Все");
  const query = get("peer-search").value.trim().toLocaleLowerCase("ru");
  const all = peerRows();
  const filtered = all.filter((row) => {
    if (filter.value && filter.value !== row.interface) return false;
    return !query || [row.publicKey, ...row.names, ...row.addresses].some((value) => value.toLocaleLowerCase("ru").includes(query));
  });

  get("peer-meta").textContent = state.loaded ? "Показано " + filtered.length + " из " + all.length : "Загрузка состояния узлов…";
  if (!filtered.length) {
    const message = !state.loaded ? "Получаем данные WireGuard…" : all.length ? "По выбранным фильтрам клиентов нет." : "Данные о клиентах отсутствуют.";
    get("peers").replaceChildren(empty(message));
    return;
  }

  const writable = state.readOnly === false;
  const hosts = hostsInDisplayOrder(state.hosts);
  const showRoutes = hosts.some((host) => {
    const routes = inventory(host.id).mihomo?.peer_routes;
    return routes?.supported === true || values(routes?.peers).length > 0;
  });
  const headers = ["Клиент / публичный ключ", "Allowed IPs", "Интерфейс", ...hosts.map((host) => host.label || host.id)];
  if (showRoutes) headers.push("VPN-выход");
  if (writable) headers.push("Действия");
  const [scroll, body] = makeTable(headers, "Состояние клиентов WireGuard по узлам");
  for (const peer of filtered) {
    const row = body.insertRow();
    const identity = element("td", "peer-cell");
    identity.append(element("span", "peer-title", [...peer.names].join(" / ") || "Без имени"));
    identity.append(element("code", "peer-key", peer.publicKey));
    const addresses = element("td", "address-cell");
    for (const address of peer.addresses) addresses.append(element("code", "", address));
    if (!peer.addresses.size) addresses.textContent = missing;
    const device = element("td");
    device.append(element("code", "", peer.interface));
    row.append(identity, addresses, device, ...hosts.map((host) => nodeCell(host, peer)));
    if (showRoutes) row.append(peerExitCell(peer, hosts));
    if (writable) {
      const actions = element("td");
      if (revokeChoices(peer).length) {
        const revoke = button("Отозвать", () => openOperation("wg.revoke", "", peer), "button dangerous compact");
        revoke.setAttribute("aria-label", "Отозвать профиль " + ([...peer.names][0] || [...peer.addresses][0] || peer.publicKey));
        actions.append(revoke);
      }
      row.append(actions);
    }
  }
  get("peers").replaceChildren(scroll);
}

function needsSubscriptionSetup(mihomo) {
  return mihomo?.subscriptions_managed === true && !mihomo.subscription_dedicated_group &&
    !values(mihomo.subscription_groups).length && !values(mihomo.exit_groups).some((group) => group.editable === true);
}

function renderSubscriptions(host, mihomo) {
  const section = element("section", "subscriptions");
  const head = element("header", "subscription-header");
  const info = element("div");
  info.append(element("h3", "", "VPN-подписки"));
  const managed = mihomo.subscriptions_managed === true;
  const groups = values(mihomo.subscription_groups);
  const dedicatedGroup = subscriptionPublicText(mihomo.subscription_dedicated_group);
  const dedicatedReady = Boolean(dedicatedGroup) && mihomo.subscription_dedicated_ready === true;
  const automatic = mihomo.subscription_automatic === true;
  const routes = groups.length ? subscriptionGroupRoutes : subscriptionRoutes;
  const editable = managed && state.readOnly === false && host.read_only !== true;
  const subscriptions = values(mihomo.subscriptions);
  const actions = element("div", "actions");
  if (managed && Object.hasOwn(routes, mihomo.route)) {
    const route = element("p", "subscription-route");
    route.append(element("span", "muted", groups.length ? "Выходы подписок" : "Маршрут управляемых правил"), tag(routes[mihomo.route], mihomo.route === "vpn" ? "ok" : ""));
    info.append(route);
    if (dedicatedGroup) {
      if (dedicatedReady) info.append(element("p", "muted", "Группа Mihomo · " + dedicatedGroup));
      const selected = subscriptionPublicText(mihomo.subscription_dedicated_selection);
      const validSelection = selected === "PROXY" ||
        (selected.startsWith("VPN: ") && subscriptionName.test(selected.slice(5)));
      if (dedicatedReady && !automatic && validSelection) {
        info.append(element("p", "muted", "Выбрано в группе " + dedicatedGroup + " · " + selected));
      }
    } else if (groups.length) {
      info.append(element("p", "muted", "Группы Mihomo · " + groups.join(", ")));
    }
  }
  if (editable) {
    const add = { action: "upsert" };
    if (needsSubscriptionSetup(mihomo) && !state.clusterWrites && targetChoices("mihomo.subscription", host.id, add).length) {
      actions.append(button("Добавить VPN-выход", () => openOperation("mihomo.subscription", host.id, add), "button primary compact"));
    }
    const route = { action: "route" };
    if (subscriptions.length && targetChoices("mihomo.subscription", host.id, route).length) {
      actions.append(button(groups.length ? "Настроить доступность выходов" : "Изменить маршрут", () => openOperation("mihomo.subscription", host.id, route)));
    }
    const enableAutomatic = { action: "automatic" };
    if (!dedicatedGroup && !automatic && subscriptions.length &&
        targetChoices("mihomo.subscription", host.id, enableAutomatic).length) {
      actions.append(button("Включить автопереключение", () => openOperation("mihomo.subscription", host.id, enableAutomatic)));
    }
    const fallback = { action: "fallback", group: dedicatedGroup };
    if (dedicatedReady && !automatic && targetChoices("mihomo.subscription", host.id, fallback).length) {
      actions.append(button("Вернуть PROXY", () => openOperation("mihomo.subscription", host.id, fallback)));
    }
  } else if (!managed) {
    info.append(element("p", "muted", "Управление подписками выключено в политике хоста."));
  }
  head.append(info, actions);
  section.append(head);

  if (!subscriptions.length) {
    section.append(element("p", "subscription-empty muted", "Подключённых подписок нет."));
    return section;
  }
  const list = element("ul", "subscription-list");
  for (const item of subscriptions) {
    const row = element("li", "subscription-row");
    const description = element("div");
    description.append(element("strong", "mono", item.name));
    const count = item.exit_count ?? (item.exits.length || null);
    const caption = count === null ? "Выходы" : "Выходы · " + count;
    if (item.exits.length) {
      const details = element("details", "subscription-exits");
      const exits = element("ul");
      for (const exit of item.exits) exits.append(element("li", "", exit));
      details.append(element("summary", "", caption), exits);
      if (count > item.exits.length) details.append(element("p", "", "Показано " + item.exits.length + " из " + count));
      description.append(details);
    } else if (count !== null) {
      description.append(element("p", "muted", caption));
    }
    row.append(description);
    if (editable) {
      const rowActions = element("div", "actions");
      const controls = [["refresh", "Обновить"], ["upsert", "Заменить ссылку"], ["delete", "Удалить"]];
      if (!automatic && groups.length && (!dedicatedGroup || dedicatedReady) && mihomo.route === "vpn" && item.exits.length) controls.unshift(["select", "Выбрать выход"]);
      for (const [action, label] of controls) {
        const target = { action, name: item.name };
        if (!targetChoices("mihomo.subscription", host.id, target).length) continue;
        const control = button(label, () => openOperation("mihomo.subscription", host.id, target));
        const subject = action === "upsert" ? " подписки " : " подписку ";
        control.setAttribute("aria-label", label + subject + item.name);
        rowActions.append(control);
      }
      row.append(rowActions);
    }
    list.append(row);
  }
  section.append(list);
  return section;
}

function exitFlags(group, member) {
  const flags = element("div", "exit-flags");
  if (member.name === group.active) flags.append(tag("Текущий", "ok"));
  const [status, tone] = member.alive === true ? exitStatuses.up :
    member.alive === false ? exitStatuses.down : exitStatuses.unknown;
  flags.append(tag(status, tone));
  return flags;
}

function configureExitsButton(host, group) {
  const control = button(operations["mihomo.fallback"], () => openOperation("mihomo.fallback", host.id, { group: group.name }));
  control.setAttribute("aria-label", "Настроить выходы группы " + group.name);
  return control;
}

function visibleExitGroups(host) {
  return values(inventory(host.id).mihomo?.exit_groups).filter((group) => subscriptionPublicText(group?.name));
}

function renderExitGroup(host, group, showActions) {
  const section = element("section", "exit-group");
  const head = element("header", "exit-group-header");
  const automatic = group.type === "Fallback";
  head.append(group.type === "Standalone" ? element("h3", "", "Другие VPN-выходы") : element("h3", "mono", group.name));
  if (automatic) head.append(tag("Автопереключение", "ok"));
  else if (group.type === "Selector") head.append(tag("Ручной выбор"));
  section.append(head);
  const members = element(automatic ? "ol" : "ul", "exit-members");
  members.setAttribute("aria-label", automatic ? "Порядок переключения" : "Выходы группы");
  for (const member of values(group.members)) {
    const name = subscriptionPublicText(member?.name);
    if (!name) continue;
    const row = element("li");
    const line = element("div", "exit-member");
    line.append(element("code", "", name), exitFlags(group, member));
    row.append(line);
    members.append(row);
  }
  if (members.childElementCount) section.append(members);
  else section.append(element("p", "muted", "Состав группы недоступен."));
  if (showActions && automatic && targetChoices("mihomo.fallback", host.id, { group: group.name }).length) {
    section.append(configureExitsButton(host, group));
  }
  return section;
}

function renderVpnExitHost(host, groups, showActions) {
  const data = inventory(host.id);
  const mihomo = data.mihomo;
  const article = element("article", "mihomo-card");
  const head = element("header", "mihomo-card-header");
  head.append(element("h2", "", hostName(host.id)));
  if (host.read_only === true) head.append(tag("Только чтение"));
  article.append(head);
  if (!mihomo?.installed) {
    article.append(empty(data.error || data.mihomo_error || (mihomo ? "Mihomo не установлен." : "Сведения о Mihomo недоступны.")));
    return article;
  }
  if (groups.length) {
    const list = element("div", "exit-groups");
    list.append(...groups.map((group) => renderExitGroup(host, group, showActions)));
    article.append(list);
  } else if (!visibleExitGroups(host).length) {
    article.append(empty("Mihomo не вернул данные о группах выходов."));
  }
  if (needsSubscriptionSetup(mihomo)) {
    article.append(renderSubscriptions(host, mihomo));
  } else if (values(mihomo.subscriptions).length) {
    const subscriptions = element("details", "legacy-vpn-subscriptions");
    subscriptions.append(element("summary", "", "Подписки"), renderSubscriptions(host, mihomo));
    article.append(subscriptions);
  }
  return article;
}

function sharedFallbacks(hosts) {
  const groupsByNode = hosts.map((host) => inventory(host.id).mihomo?.installed ?
    visibleExitGroups(host).filter((group) => group.type === "Fallback") : []);
  const nativeGroupExists = groupsByNode.some((groups, index) => groups.some((group) =>
    group.name !== inventory(hosts[index].id).mihomo?.subscription_dedicated_group));
  const primaryGroups = groupsByNode.map((groups, index) => groups.filter((group) =>
    !nativeGroupExists || group.name !== inventory(hosts[index].id).mihomo?.subscription_dedicated_group));
  const [first, second] = primaryGroups;
  const shared = [];
  for (const group of first) {
    const peer = second.find((item) => item.name === group.name);
    if (!peer) continue;
    const order = values(group.members).map((member) => subscriptionPublicText(member?.name));
    const peerOrder = values(peer.members).map((member) => subscriptionPublicText(member?.name));
    if (!order.length || order.length !== peerOrder.length || new Set(order).size !== order.length ||
        !order.every((name, index) => name && name === peerOrder[index])) continue;
    if (Array.isArray(group.configured) && Array.isArray(peer.configured) &&
        (group.configured.length !== peer.configured.length ||
          !group.configured.every((name, index) => name === peer.configured[index]))) continue;
    shared.push([group, peer]);
  }
  const missingNodes = hosts.filter((host) => !inventory(host.id).mihomo?.installed || !visibleExitGroups(host).length);
  const groupCount = new Set(primaryGroups.flatMap((groups) => groups.map((group) => group.name))).size;
  return { shared, missingNodes, divergent: groupCount > shared.length };
}

function renderSharedFallback(hosts, groups) {
  const name = groups[0].name;
  const card = element("article", "mihomo-card shared-fallback");
  const header = element("header", "mihomo-card-header");
  const title = element("div", "shared-fallback-title");
  title.append(element("h2", "mono", name), tag("Автопереключение", "ok"));
  header.append(title);
  if (targetChoices("mihomo.fallback", hosts[0].id, { group: name }).some((choice) => choice.ids.length === 2)) {
    header.append(configureExitsButton(hosts[0], groups[0]));
  }
  const table = element("table", "shared-fallback-order");
  table.setAttribute("aria-label", "Порядок переключения · " + name);
  const columns = table.createTHead().insertRow();
  for (const label of ["№", "Выход", ...hosts.map((host) => hostName(host.id))]) {
    const cell = element("th", "", label);
    cell.scope = "col";
    columns.append(cell);
  }
  const body = table.createTBody();
  groups[0].members.forEach((member, index) => {
    const row = body.insertRow();
    row.append(element("td", "shared-fallback-rank", index + 1));
    const exit = element("th");
    exit.scope = "row";
    exit.append(element("code", "", member.name));
    row.append(exit);
    groups.forEach((group) => row.insertCell().append(exitFlags(group, group.members[index])));
  });
  card.append(header, table);
  return card;
}

function renderVpnExits() {
  const ordered = hostsInDisplayOrder(state.hosts);
  const pair = values(state.cluster?.hosts).map((id) => ordered.find((host) => host.id === id) || { id });
  const add = { action: "upsert" };
  const source = state.clusterWrites && ordered.find((host) => needsSubscriptionSetup(inventory(host.id).mihomo) &&
    targetChoices("mihomo.subscription", host.id, add).length);
  const actions = source ? [button("Добавить VPN-выход", () => openOperation("mihomo.subscription", source.id, add), "button primary")] : [];
  get("vpn-exit-actions").replaceChildren(...actions);
  const output = get("vpn-exit-hosts");
  if (!ordered.length) {
    output.replaceChildren(empty(state.loaded ? "В реестре нет подключённых узлов." : "Загрузка узлов…"));
    return;
  }
  if (pair.length !== 2) {
    output.replaceChildren(...ordered.map((host) => renderVpnExitHost(host, visibleExitGroups(host), true)));
    return;
  }

  const { shared, missingNodes, divergent } = sharedFallbacks(pair);
  const panels = shared.map((groups) => renderSharedFallback(pair, groups));
  const commonNames = new Set(shared.map(([group]) => group.name));
  const nodeGroups = pair.map((host) => visibleExitGroups(host).filter((group) => !commonNames.has(group.name)));
  const otherHosts = ordered.filter((host) => !pair.some((node) => node.id === host.id));
  const nodeDetails = pair.map((host, index) => {
    const mihomo = inventory(host.id).mihomo;
    return nodeGroups[index].length || values(mihomo?.subscriptions).length || needsSubscriptionSetup(mihomo);
  });
  if ((missingNodes.length || divergent) && !(source && !shared.length && !divergent)) {
    const message = missingNodes.length ?
      "Нет данных о VPN-выходах · " + missingNodes.map((host) => hostName(host.id)).join(", ") :
      "Состав или порядок групп различается на узлах.";
    panels.push(element("p", "notice", message));
  }
  if (!shared.length || missingNodes.length || divergent || nodeDetails.some(Boolean)) {
    const nodes = pair.flatMap((host, index) =>
      !shared.length || missingNodes.length || divergent || nodeDetails[index] ?
        [renderVpnExitHost(host, nodeGroups[index], !state.clusterWrites || index === 0)] : []);
    if (shared.length) {
      const details = element("details", "vpn-node-details");
      details.open = missingNodes.length > 0 || divergent;
      const stack = element("div", "mihomo-hosts");
      stack.append(...nodes);
      details.append(element("summary", "", "Подробнее по узлам"), stack);
      panels.push(details);
    } else {
      panels.push(...nodes);
    }
  }
  panels.push(...otherHosts.map((host) => renderVpnExitHost(host, visibleExitGroups(host), true)));
  output.replaceChildren(...panels);
}

function renderMihomo() {
  const nodes = state.hosts.map((host) => {
    const data = inventory(host.id);
    const mihomo = data.mihomo;
    const article = element("article", "mihomo-card");
    const head = element("header", "mihomo-card-header");
    const title = element("div");
    title.append(element("h2", "", host.label || host.id));
    if (mihomo?.installed && mihomo.version) title.append(element("p", "mono", mihomo.version));
    head.append(title);
    if (host.read_only === true) head.append(tag("Только чтение"));
    if (!mihomo) head.append(tag("Нет данных", "warn"));
    else head.append(mihomo.installed ? tag("Установлен", "ok") : tag("Не установлен"));
    article.append(head);

    const providers = values(mihomo?.providers);
    if (!providers.length) {
      const message = data.error || data.mihomo_error || (mihomo?.installed ? "Поставщики правил отсутствуют." : "Сведения о поставщиках правил недоступны.");
      article.append(empty(message));
      return article;
    }
    const columns = ["Список правил", "Группа", "Ревизия", "Последняя проверка"];
    if (state.readOnly === false) columns.push("Действия");
    const [scroll, body] = makeTable(columns, "Списки правил Mihomo, " + hostName(host.id));
    for (const provider of providers) {
      const row = body.insertRow();
      const name = element("td", "provider-cell");
      if (Array.isArray(provider.rules)) {
        const detail = element("details");
        detail.append(element("summary", "", provider.name));
        detail.append(element("pre", "", provider.rules.map(formatScalar).join("\n") || "Нет правил"));
        name.append(detail);
      } else {
        name.textContent = provider.name;
      }
      row.append(name, element("td", "", provider.group || missing), element("td", "mono", provider.revision || missing), element("td", "", formatDate(provider.checked_at)));
      if (state.readOnly === false) {
        const actions = element("td");
        const actionGroup = element("div", "actions");
        if (host.read_only !== true && provider.editable !== false && Array.isArray(provider.rules)) {
          actionGroup.append(button("Изменить", () => openOperation("mihomo.rules", host.id, provider)));
        }
        actionGroup.append(button("Проверить", () => openProbe(host.id, provider.name)));
        actions.append(actionGroup);
        row.append(actions);
      }
    }
    article.append(scroll);
    return article;
  });
  get("mihomo-hosts").replaceChildren(...(nodes.length ? nodes : [empty(state.loaded ? "В реестре нет подключённых узлов." : "Загрузка узлов…")]));
}

function statusTag(status) {
  const [label, tone] = Object.hasOwn(statuses, status) ? statuses[status] : [status || missing, ""];
  return tag(label, tone);
}

function renderJobs() {
  const jobs = [...state.jobs].sort((a, b) => (Date.parse(b.created_at) || Number(b.created_at) || 0) - (Date.parse(a.created_at) || Number(a.created_at) || 0));
  get("job-meta").textContent = state.jobsLoaded ? "Записей " + jobs.length : "Загрузка журнала…";
  if (state.jobError || !jobs.length) {
    get("jobs").replaceChildren(empty(state.jobError || (state.jobsLoaded ? "Операций пока нет." : "Получаем журнал…")));
    return;
  }

  const [scroll, body] = makeTable(["Операция", "Создана", "Состояние", "Подтверждение"], "Журнал операций");
  for (const job of jobs) {
    const row = body.insertRow();
    const summary = element("td", "job-summary");
    summary.append(element("p", "peer-title", operations[job.kind] || job.kind || job.id));
    if (job.summary) summary.append(element("p", "muted", formatScalar(job.summary)));
    const status = element("td");
    status.append(statusTag(job.status));
    const action = element("td");
    action.append(button("Открыть", () => openReceipt(job)));
    row.append(summary, element("td", "", formatDate(job.created_at)), status, action);
  }
  get("jobs").replaceChildren(scroll);
}

function renderActions() {
  const canWrite = state.readOnly === false;
  get("read-only-mode").hidden = state.readOnly !== true;
  for (const action of document.querySelectorAll("[data-operation]")) {
    const available = !state.clusterWrites || clusterWriteKinds.has(action.dataset.operation);
    action.hidden = !canWrite || !available;
    action.disabled = !canWrite || !available || targetChoices(action.dataset.operation).length === 0;
  }
  get("open-probe").hidden = !canWrite;
  get("open-probe").disabled = probeHosts().length === 0;
}

async function refresh() {
  if (state.loading) return;
  state.loading = true;
  state.observerRequest?.abort();
  get("refresh").disabled = true;
  get("sync-state").textContent = "Обновление…";
  notice("main-error");

  await Promise.all([
    !get("view-cluster").hidden && refreshCluster(),
    (async () => {
      try {
        const data = await api("/api/hosts");
        state.readOnly = data.read_only === true;
        state.clusterWrites = data.cluster_writes === true;
        renderActions();
        const hosts = values(data.hosts).filter((host) => typeof host?.id === "string" && host.id);
        const entries = await Promise.all(hosts.map(async (host) => {
          try {
            return [host.id, subscriptionInventory(await api("/api/hosts/" + encodeURIComponent(host.id) + "/inventory"))];
          } catch (error) {
            return [host.id, { error: errorText(error) }];
          }
        }));
        state.hosts = hosts;
        state.cluster = values(data.cluster?.hosts).length === 2 && typeof data.cluster?.interface === "string" ? data.cluster : null;
        state.inventory = new Map(entries);
        state.observers = new Map(entries.map(([id, entry]) => [id, observerResult(entry, state.observers.get(id))]));
      } catch (error) {
        state.readOnly = null;
        state.clusterWrites = false;
        state.hosts = [];
        state.cluster = null;
        state.inventory.clear();
        state.observers.clear();
        notice("main-error", "Не удалось получить список узлов. " + errorText(error));
      } finally {
        state.loaded = true;
        renderHosts();
        renderPeers();
        renderMihomo();
        renderVpnExits();
        if (!get("view-cluster").hidden) renderCluster();
        if (monitoringVisible()) renderMonitoring();
        renderActions();
      }
    })(),
    (async () => {
      try {
        state.jobs = values((await api("/api/jobs")).jobs).map(publicJob);
        state.jobError = "";
      } catch (error) {
        state.jobError = "Не удалось получить журнал. " + errorText(error);
      } finally {
        state.jobsLoaded = true;
        renderJobs();
      }
    })(),
  ]).finally(() => {
    state.loading = false;
    get("refresh").disabled = false;
    const unavailable = [...state.inventory.values()].some((data) => data.error || data.wireguard_error || data.mihomo_error);
    const incomplete = !get("main-error").hidden || state.jobError || unavailable;
    get("sync-state").textContent = incomplete ? "Есть ошибки обновления" : "Обновлено в " + formatDate(Date.now(), shortTime);
  });
}

const clusterWriteKinds = new Set(["wg.peer", "wg.revoke", "mihomo.rules", "mihomo.domain", "mihomo.provider", "mihomo.subscription", "mihomo.fallback", "mihomo.peer_exit"]);

function sharedRuleProviders(hosts) {
  const sets = hosts.map((id) => values(inventory(id).mihomo?.providers)
    .filter((item) => item.editable !== false && Array.isArray(item.rules)));
  const [first = [], ...others] = sets;
  return first.filter((provider) => others.every((providers) => providers.some(
    (item) => item.name === provider.name && item.group === provider.group)));
}

function sharedProviderGroups(hosts) {
  return hosts.length ? ["DIRECT", "PROXY", "NX-VPN"].filter((group) => hosts.every((id) => {
    const mihomo = inventory(id).mihomo;
    return mihomo?.provider_creation_enabled === true && values(mihomo.provider_create_groups).includes(group);
  })) : [];
}

function eligibleHosts(kind) {
  if (state.readOnly !== false || (state.clusterWrites && !clusterWriteKinds.has(kind))) return [];
  return state.hosts.filter(({ id, kind: hostKind, local, read_only: readOnly }) => {
    if (readOnly === true) return false;
    const data = inventory(id);
    switch (kind) {
      case "wg.peer":
      case "wg.revoke": return values(data.wireguard?.interfaces).length > 0;
      case "wg.interface": return (hostKind === "apu" || local === true) && Boolean(data.wireguard);
      case "gateway": return data.gateway?.supported === true && data.gateway.status === "disabled" && gatewayInterfaces(id).length > 0;
      case "mihomo.install": return data.mihomo?.installed === false;
      case "mihomo.rules": return data.mihomo?.installed === true;
      case "mihomo.domain": return data.mihomo?.installed === true && sharedRuleProviders([id]).length > 0;
      case "mihomo.provider": return data.mihomo?.installed === true && sharedProviderGroups([id]).length > 0;
      case "mihomo.subscription": return data.mihomo?.installed === true && data.mihomo.subscriptions_managed === true;
      case "mihomo.fallback": return data.mihomo?.installed === true &&
        values(data.mihomo.exit_groups).some((group) => group.type === "Fallback" && group.editable === true);
      case "mihomo.peer_exit": return data.mihomo?.peer_routes?.supported === true;
      default: return false;
    }
  });
}

function textField(settings) {
  const { name, label, help, full, value, ...attributes } = settings;
  const field = element("label", full ? "span-all" : "");
  const title = element("span", "", label);
  const control = element("input");
  control.name = name;
  control.spellcheck = false;
  control.autocomplete = "off";
  control.setAttribute("autocapitalize", "off");
  for (const [key, setting] of Object.entries(attributes)) control[key] = setting;
  if (value !== undefined) control.value = value;
  if (control.id) {
    title.id = control.id + "-label";
    control.setAttribute("aria-labelledby", title.id);
  }
  field.append(title, control);
  if (help) {
    const hint = element("span", "help", help);
    if (control.id) {
      hint.id = control.id + "-help";
      control.setAttribute("aria-describedby", hint.id);
    }
    field.append(hint);
  }
  return field;
}

function checkedHosts() {
  const selected = get("target-options").querySelector("input:checked");
  return selected ? selected.value.split(",") : [];
}

function peerInterfaces(hosts) {
  const { cluster } = state;
  if (hosts.length === 2) return [cluster.interface];
  return values(inventory(hosts[0]).wireguard?.interfaces).map((device) => device.name)
    .filter((name) => !cluster?.hosts.includes(hosts[0]) || name !== cluster.interface);
}

function gatewayInterfaces(id) {
  const { cluster } = state;
  return values(inventory(id).gateway?.interfaces)
    .filter((name) => !cluster?.hosts.includes(id) || name !== cluster.interface);
}

function revokeChoices(peer) {
  if (!peer) return [];
  const eligible = eligibleHosts("wg.revoke");
  const pair = state.cluster;
  const selected = pair?.interface === peer.interface;
  const matching = ({ id }) => {
    const row = peer.nodes.get(id);
    return row?.configured === true && row.runtime === true;
  };
  const choices = eligible.filter((host) => matching(host) && (!selected || !pair.hosts.includes(host.id)))
    .map((host) => ({ ids: [host.id], label: hostName(host.id) }));
  if (selected && pair.hosts.every((id) => eligible.some((host) => host.id === id) &&
    values(inventory(id).wireguard?.interfaces).some((item) => item.name === peer.interface)) &&
    pair.hosts.some((id) => matching({ id })) &&
    pair.hosts.every((id) => !peer.nodes.has(id) || matching({ id }))) {
    choices.unshift({ ids: pair.hosts, label: "Пара HA · " + pair.hosts.map(hostName).join(" / ") });
  }
  return state.clusterWrites ? choices.filter((choice) => choice.ids.length === 2) : choices;
}

function subscriptionCanTarget(id, source, details) {
  const mihomo = inventory(id).mihomo;
  if (details?.action === "automatic") {
    return mihomo.subscription_automatic_supported === true && mihomo.subscription_automatic !== true && values(mihomo.subscriptions).length > 0;
  }
  if (details?.action === "fallback") {
    return mihomo.subscription_dedicated_ready === true && mihomo.subscription_automatic !== true && mihomo.subscription_dedicated_group === details.group;
  }
  if (details?.action === "select" && mihomo.subscription_automatic === true) return false;
  if (details?.action === "upsert" && !details.name) {
    return Boolean(mihomo.subscription_automatic_supported) === Boolean(inventory(source).mihomo?.subscription_automatic_supported);
  }
  return !details?.name || values(mihomo.subscriptions).some((item) => item.name === details.name);
}

function editableFallback(id, name) {
  return values(inventory(id).mihomo?.exit_groups).find((group) =>
    group.name === name && group.type === "Fallback" && group.editable === true && Array.isArray(group.configured));
}

function peerExitChoices(peer) {
  if (!peer) return [];
  const hosts = eligibleHosts("mihomo.peer_exit");
  const { cluster } = state;
  const pair = cluster?.interface === peer.interface ? values(cluster?.hosts) : [];
  const sharedPeer = pair.some((id) => peer.nodes.has(id));
  const candidates = new Map();
  for (const host of hosts) {
    if (!peer.nodes.has(host.id)) continue;
    const route = peerRoute(host.id, peer);
    if (route?.editable !== true || !["default", "managed"].includes(route.mode) || !peerRouteAddresses(route)) continue;
    const exits = [...new Set(values(inventory(host.id).mihomo?.peer_routes?.exits).map(subscriptionPublicText).filter(Boolean))];
    if (exits.length) candidates.set(host.id, { route, exits });
  }
  const choices = state.clusterWrites ? [] : hosts.filter((host) =>
    candidates.has(host.id) && (!sharedPeer || !pair.includes(host.id))
  ).map((host) => ({ ids: [host.id], label: hostName(host.id), exits: candidates.get(host.id).exits }));
  if (sharedPeer && pair.every((id) => candidates.has(id))) {
    const [left, right] = pair.map((id) => candidates.get(id));
    const exits = left.exits.filter((exit) => right.exits.includes(exit));
    if (samePeerRoute(left.route, right.route) && exits.length) {
      choices.unshift({ ids: pair, label: "Пара HA · " + pair.map(hostName).join(" / "), exits });
    }
  }
  return choices;
}

function targetChoices(kind, id = "", provider = null) {
  if (kind === "wg.revoke") return revokeChoices(provider);
  if (kind === "mihomo.peer_exit") return peerExitChoices(provider);
  const hosts = eligibleHosts(kind);
  const single = hosts.filter((host) => (!id || host.id === id) &&
    (kind !== "wg.peer" || peerInterfaces([host.id]).length) &&
    (kind !== "mihomo.subscription" || subscriptionCanTarget(host.id, id, provider)) &&
    (kind !== "mihomo.fallback" || editableFallback(host.id, provider?.group)));
  const choices = state.clusterWrites ? [] : single.map((host) => ({ ids: [host.id], label: hostName(host.id) }));
  const { cluster } = state;
  if (!cluster || !cluster.hosts.every((hostId) => hosts.some((host) => host.id === hostId))) return choices;
  const pair = { ids: cluster.hosts, label: "Пара HA · " + cluster.hosts.map(hostName).join(" / ") };
  if (kind === "wg.peer" && cluster.hosts.every((hostId) => values(inventory(hostId).wireguard?.interfaces)
    .some((device) => device.name === cluster.interface))) {
    choices.unshift(pair);
  }
  if (kind === "mihomo.rules" && cluster.hosts.includes(id) && cluster.hosts.every((hostId) =>
    values(inventory(hostId).mihomo?.providers).some((item) => item.name === provider?.name && item.editable !== false && Array.isArray(item.rules)))) {
    choices.push(pair);
  }
  if ((kind === "mihomo.domain" && sharedRuleProviders(cluster.hosts).length) ||
      (kind === "mihomo.provider" && sharedProviderGroups(cluster.hosts).length)) {
    choices.unshift(pair);
  }
  if (kind === "mihomo.subscription" && cluster.hosts.includes(id) &&
      cluster.hosts.every((hostId) => subscriptionCanTarget(hostId, id, provider))) {
    choices.unshift(pair);
  }
  if (kind === "mihomo.fallback" && cluster.hosts.includes(id)) {
    const current = editableFallback(id, provider?.group)?.configured;
    if (current && cluster.hosts.every((hostId) => {
      const members = editableFallback(hostId, provider?.group)?.configured;
      return members?.length === current.length && members.every((name, index) => name === current[index]);
    })) choices.unshift(pair);
  }
  return choices;
}

function renderPlanInterfaces() {
  const select = get("plan-interface");
  if (!select) return;
  const hosts = checkedHosts();
  const choices = state.operation === "gateway" ? gatewayInterfaces(hosts[0]) : peerInterfaces(hosts);
  selectOptions(select, choices.map((name) => [name, name]), "Выберите интерфейс");
  const filter = get("interface-filter").value;
  if (!select.value && choices.includes(filter)) select.value = filter;
  if (!select.value && choices.length === 1) select.value = choices[0];
  renderPeerDefaults();
}

function renderPeerDefaults() {
  const endpoint = get("client-endpoint");
  const dns = get("client-dns");
  const selected = get("plan-interface")?.value;
  if (!endpoint || !dns || !selected) return;
  const hosts = checkedHosts();
  const gateway = inventory(hosts[0]).gateway;
  const ready = gateway?.enabled === true && gateway.interface === selected;
  const suggestedEndpoint = ready && hosts.length === 1 ? gateway.bootstrap?.endpoint : "";
  endpoint.placeholder = suggestedEndpoint || "vpn.example.com:51820";
  endpoint.required = !suggestedEndpoint;
  dns.placeholder = (ready ? gateway.dns_address : "") || "10.8.0.1";
}

function interfaceSelect() {
  const field = element("label");
  field.append(element("span", "", "Интерфейс"));
  const select = element("select");
  select.id = "plan-interface";
  select.name = "interface";
  select.required = true;
  select.addEventListener("change", renderPeerDefaults);
  field.append(select);
  return field;
}

function peerFields() {
  return [
    interfaceSelect(),
    textField({ name: "name", label: "Имя клиента", placeholder: "phone", maxLength: 32, pattern: "[a-z0-9][a-z0-9_\\-]{0,31}", help: "Строчные латинские буквы, цифры, дефис и подчёркивание.", required: true }),
    textField({ name: "allowed_ips", label: "Адреса клиента", placeholder: "10.8.0.25/32", help: "Адреса через пробел или запятую.", required: true }),
    textField({ id: "client-endpoint", name: "endpoint", label: "Endpoint", placeholder: "vpn.example.com:51820", required: true }),
    textField({ name: "client_routes", label: "Маршруты клиента", placeholder: "10.8.0.0/24", help: "Если пусто, для интерфейса со шлюзом Mihomo используется полный туннель, для остальных — подсети интерфейса." }),
    textField({ id: "client-dns", name: "dns", label: "DNS клиента", placeholder: "10.8.0.1" }),
  ];
}

function interfaceFields() {
  return [
    textField({ name: "interface", label: "Имя интерфейса", placeholder: "wg-nx1", maxLength: 15, pattern: "wg-nx[A-Za-z0-9_.\\-]{0,10}", required: true }),
    textField({ name: "port", label: "UDP-порт", type: "number", min: 1024, max: 65535, required: true, placeholder: "51821" }),
    textField({ name: "addresses", label: "Адреса узла", placeholder: "10.9.0.1/24", help: "Адреса через пробел или запятую.", full: true, required: true }),
  ];
}

function ruleFields(rules) {
  const group = element("fieldset", "span-all rule-fields");
  group.append(element("legend", "", "Правила"));
  group.append(element("p", "help", "Измените или удалите нужные строки. Порядок сохраняется."));
  const rows = element("div", "rule-rows");
  const add = button("Добавить правило", () => appendRule("").focus());

  function updateLabels() {
    [...rows.children].forEach((row, index) => {
      const label = "правило " + (index + 1);
      row.querySelector("input").setAttribute("aria-label", label);
      row.querySelector("button").setAttribute("aria-label", "Удалить " + label);
    });
    add.disabled = rows.children.length >= 350;
  }

  function appendRule(value) {
    const row = element("div", "rule-row");
    const input = element("input", "mono");
    input.name = "rule";
    input.placeholder = "DOMAIN-SUFFIX,example.com";
    input.value = value;
    input.autocomplete = "off";
    input.spellcheck = false;
    const remove = button("Удалить", () => {
      const next = row.nextElementSibling || row.previousElementSibling;
      row.remove();
      updateLabels();
      (next?.querySelector("input") || add).focus();
    });
    row.append(input, remove);
    rows.append(row);
    updateLabels();
    return input;
  }

  for (const rule of rules) appendRule(rule);
  group.append(rows, add);
  return group;
}

function ruleChoice(id, name, title, choices = [], placeholder) {
  const label = element("label", "span-all");
  const control = element("select");
  control.id = id;
  control.name = name;
  control.required = true;
  selectOptions(control, choices, placeholder);
  label.append(element("span", "", title), control);
  return label;
}

function ruleChangeFields(kind) {
  const create = kind === "mihomo.provider";
  const fields = create ? [
    textField({ name: "provider", label: "Имя списка", required: true, maxLength: 32, full: true,
      pattern: "[a-z0-9][a-z0-9_\\-]{0,31}", placeholder: "my-vpn-domains",
      help: "Строчные латинские буквы, цифры, дефис и подчёркивание." }),
    ruleChoice("rule-change-group", "group", "Куда направлять трафик"),
  ] : [ruleChoice("rule-change-provider", "provider", "Список правил")];
  fields.push(textField({ name: "domain", label: create ? "Первый домен (необязательно)" : "Домен", required: !create,
    maxLength: 254, placeholder: "example.com", full: true, help: "Имя без схемы, порта и пути." }));
  fields.push(ruleChoice("rule-change-domain-type", "domain_type", "Совпадение", [
    ["DOMAIN", "Только указанный домен"], ["DOMAIN-SUFFIX", "Домен и его поддомены"],
  ]));
  if (create) {
    const container = element("div", "span-all check-list");
    container.id = "rule-change-fake-ip-field";
    container.hidden = true;
    const flag = element("input");
    flag.type = "checkbox";
    flag.name = "fake_ip";
    flag.id = "rule-change-fake-ip";
    flag.disabled = true;
    const label = element("label");
    label.append(flag, element("span", "", "Выдавать Fake-IP для доменов списка"));
    container.append(label);
    fields.push(container);
  }
  return fields;
}

function renderPlanRuleChoices() {
  const hosts = checkedHosts();
  if (state.operation === "mihomo.domain") {
    const control = get("rule-change-provider");
    if (!control) return;
    const options = sharedRuleProviders(hosts).map((provider) => [provider.name, provider.name + " → " + provider.group]);
    selectOptions(control, options, "Выберите список");
  }
  if (state.operation === "mihomo.provider") {
    const control = get("rule-change-group");
    if (!control) return;
    selectOptions(control, sharedProviderGroups(hosts).map((name) => [name, name]), "Выберите группу");
    const available = hosts.length > 0 && hosts.every((id) => inventory(id).mihomo?.provider_create_fake_ip === true);
    const flag = get("rule-change-fake-ip");
    get("rule-change-fake-ip-field").hidden = !available;
    flag.disabled = !available;
    if (!available) flag.checked = false;
  }
}

function subscriptionFields(action, name, mihomo) {
  const hiddenAction = element("input");
  hiddenAction.type = "hidden";
  hiddenAction.name = "action";
  hiddenAction.value = action;
  const fields = [hiddenAction];
  const dedicatedGroup = subscriptionPublicText(mihomo.subscription_dedicated_group);
  if (action === "automatic") {
    fields.push(element("p", "help span-all", "Mihomo будет выбирать доступный выход по порядку. Перед применением можно сверить цепочку для каждого узла."));
    return fields;
  }
  if (action === "fallback") {
    fields.push(textField({ name: "group", label: "Группа Mihomo", value: dedicatedGroup, readOnly: true, full: true }));
    return fields;
  }
  if (action !== "route") {
    fields.push(textField({ id: "subscription-name", name: "name", label: "Имя подписки", value: name, readOnly: Boolean(name), placeholder: "vpn-main", maxLength: 64, pattern: subscriptionNamePattern, help: name ? "" : "Начните с латинской буквы или цифры. В имени также допустимы точка, дефис и подчёркивание.", full: true, required: true }));
  }
  if (action === "upsert") {
    fields.push(textField({ id: "subscription-url", name: "url", label: "HTTPS-ссылка подписки", type: "password", autocomplete: "new-password", inputMode: "url", maxLength: 4096, help: "Поддерживаются YAML Mihomo/Clash и списки URI, в том числе в Base64. При повторном предпросмотре вставьте ссылку заново.", full: true, required: true }));
    if (!name && mihomo.subscription_automatic_supported === true) {
      const automatic = element("input");
      automatic.type = "hidden";
      automatic.name = "automatic";
      automatic.value = "1";
      const route = element("input");
      route.type = "hidden";
      route.name = "route";
      route.value = "vpn";
      fields.push(automatic, route, element("p", "help span-all", "Выходы добавятся в цепочку автопереключения Mihomo. Порядок можно сверить перед применением."));
      return fields;
    }
  }
  if (action === "select") {
    const selected = values(mihomo.subscriptions).find((item) => item.name === name);
    const choices = [
      ["group", "Группа Mihomo", values(mihomo.subscription_groups).map((group) => [group, group])],
      ["exit", "Выход подписки", values(selected?.exits).map((exit, index) => [String(index + 1), exit])],
    ];
    for (const [key, title, options] of choices) {
      const label = element("label");
      const select = element("select");
      select.name = key;
      select.required = true;
      selectOptions(select, options, "Выберите значение");
      label.append(element("span", "", title), select);
      fields.push(label);
    }
  }
  if (action === "upsert" || action === "route") {
    const groups = values(mihomo.subscription_groups);
    const routes = groups.length ? subscriptionGroupRoutes : subscriptionRoutes;
    const label = element("label", "span-all");
    const title = element("span", "", groups.length ? "Доступность выходов в группах" : "Маршрут управляемых правил");
    title.id = "subscription-route-label";
    const guidance = dedicatedGroup ? "Выходы будут доступны в группе " + dedicatedGroup + "." :
      groups.length ? "Выходы добавляются в группы " + groups.join(", ") + ". Текущий выбор группы сохраняется." :
        "Через VPN идут соединения, совпавшие с управляемыми правилами этого узла. Остальной трафик идёт напрямую.";
    const help = element("span", "help", guidance);
    help.id = "subscription-route-help";
    const route = element("select");
    route.name = "route";
    route.setAttribute("aria-labelledby", title.id);
    route.setAttribute("aria-describedby", help.id);
    selectOptions(route, Object.entries(routes), action === "upsert" ? "Сохранить текущий режим" : "");
    if (action === "upsert" && dedicatedGroup && mihomo.subscription_dedicated_ready !== true) route.value = "vpn";
    if (action === "route" && Object.hasOwn(routes, mihomo.route)) route.value = mihomo.route;
    label.append(title, route, help);
    fields.push(label);
  }
  return fields;
}

function fallbackCandidates(hosts, group) {
  const [first = [], ...others] = hosts.map((host) => values(editableFallback(host, group)?.available));
  return first.filter((name) => others.every((list) => list.includes(name)));
}

function fallbackFields(group, host) {
  const existing = editableFallback(host, group);
  const entries = [...existing.configured];
  const field = element("fieldset", "span-all fallback-fields");
  field.id = "fallback-fields";
  const name = element("input");
  name.name = "group";
  name.type = "hidden";
  name.value = group;
  const rows = element("ol", "fallback-order");
  const append = element("div", "fallback-append");
  const label = element("label", "", "Добавить настроенный выход");
  const selection = element("select");
  const add = button("Добавить", () => {
    if (!selection.value) return;
    entries.push(selection.value);
    renderRows(entries.length - 1);
  });
  label.append(selection);
  append.append(label, add);
  selection.addEventListener("change", () => { add.disabled = !selection.value; });
  field.addEventListener("targetchange", refreshCandidates);

  function refreshCandidates() {
    const candidates = [...new Set([...fallbackCandidates(checkedHosts(), group), ...existing.configured])]
      .filter((exit) => !entries.includes(exit));
    selectOptions(selection, candidates.map((exit) => [exit, exit]), "Выберите выход");
    append.hidden = !candidates.length;
    add.disabled = !selection.value;
  }

  function move(index, step, action) {
    const next = index + step;
    [entries[index], entries[next]] = [entries[next], entries[index]];
    renderRows(next, action);
  }

  function renderRows(focus, action = 0) {
    rows.replaceChildren(...entries.map((exit, index) => {
      const row = element("li");
      const line = element("div", "fallback-member");
      const controls = element("div", "fallback-member-actions");
      const input = element("input");
      input.type = "hidden";
      input.name = "member";
      input.value = exit;
      const up = button("↑", () => move(index, -1, 0));
      const down = button("↓", () => move(index, 1, 1));
      const remove = button("Убрать", () => {
        entries.splice(index, 1);
        renderRows(Math.min(index, entries.length - 1), 2);
      });
      up.disabled = index === 0;
      down.disabled = index === entries.length - 1;
      remove.disabled = entries.length < 2;
      up.setAttribute("aria-label", "Поднять " + exit);
      down.setAttribute("aria-label", "Опустить " + exit);
      remove.setAttribute("aria-label", "Убрать " + exit + " из группы");
      controls.append(up, down, remove);
      line.append(element("code", "", exit), controls, input);
      row.append(line);
      return row;
    }));
    refreshCandidates();
    const controls = rows.children[focus]?.querySelectorAll("button");
    if (controls) (controls[action].disabled ? [...controls].find((control) => !control.disabled) : controls[action])?.focus();
  }

  field.append(element("legend", "", "Порядок переключения · " + group), name, rows, append);
  if (values(existing.members).length > existing.configured.length) {
    field.append(element("p", "help", "Выходы из подписок сохранят свой порядок после этого списка."));
  }
  renderRows();
  return field;
}

function peerExitFields(peer, choices) {
  const field = element("div", "span-all peer-exit-fields");
  const client = [...peer.names].join(" / ") || [...peer.addresses][0] || "Без имени";
  field.append(detailList([["Клиент", client], ["Интерфейс", peer.interface]]));
  for (const [key, value] of [["interface", peer.interface], ["public_key", peer.publicKey]]) {
    const input = element("input");
    input.name = key;
    input.type = "hidden";
    input.value = value;
    field.append(input);
  }
  const label = element("label", "", "VPN-выход");
  const control = element("select");
  control.name = "exit";
  control.id = "peer-vpn-exit";
  label.append(control);
  field.append(label);
  const renderOptions = () => {
    const checked = checkedHosts();
    const target = choices.find((choice) => choice.ids.join(",") === checked.join(","));
    if (!target) return;
    const previous = subscriptionPublicText(peerRoute(checked[0], peer)?.exit);
    const available = target.exits.includes(previous) || !previous ? target.exits : [...target.exits, previous];
    control.replaceChildren(new Option(peerExitName(""), ""), ...available.map((exit) => new Option(exit, exit)));
    control.value = previous;
  };
  field.addEventListener("targetchange", renderOptions);
  field.id = "peer-exit-fields";
  renderOptions();
  return field;
}

function openOperation(kind, id = "", details = null) {
  const choices = targetChoices(kind, id, details);
  if (!choices.length) return;
  state.operation = kind;
  state.plan = null;
  const form = get("plan-form");
  form.hidden = false;
  get("plan-preview").hidden = true;
  const subscription = kind === "mihomo.subscription";
  get("editor-heading").textContent = subscription ? (details.action === "upsert" && !details.name ? "Добавить VPN-выход" : subscriptionActions[details.action]) : operations[kind];
  get("editor-context").textContent = subscription || kind === "mihomo.fallback" ? sections["vpn-exits"] : kind.startsWith("wg.") || kind === "gateway" || kind === "mihomo.peer_exit" ? "WireGuard" : "Mihomo";
  const revoke = kind === "wg.revoke";
  const remove = revoke || subscription && details.action === "delete";
  const applyButton = get("apply-plan");
  applyButton.classList.toggle("primary", !remove);
  applyButton.classList.toggle("dangerous", remove);
  applyButton.dataset.label = revoke ? "Подтвердить и отозвать" : remove ? "Подтвердить и удалить" : "Подтвердить и применить";
  applyButton.textContent = applyButton.dataset.label;
  notice("editor-error");
  notice("apply-error");

  const options = choices.map((choice, index) => {
    const label = element("label");
    const control = element("input");
    control.name = "target";
    control.type = "radio";
    control.value = choice.ids.join(",");
    control.checked = index === 0;
    label.append(control, element("span", "", choice.label));
    control.addEventListener("change", () => {
      notice("editor-error");
      renderPlanInterfaces();
      renderPlanRuleChoices();
      get("fallback-fields")?.dispatchEvent(new Event("targetchange"));
      get("peer-exit-fields")?.dispatchEvent(new Event("targetchange"));
    });
    return label;
  });
  get("target-options").replaceChildren(...options);

  let fields = [];
  if (kind === "wg.peer") fields = peerFields();
  if (revoke) fields = [
    textField({ name: "interface", label: "Интерфейс", value: details.interface, readOnly: true }),
    textField({ name: "public_key", label: "Публичный ключ клиента", value: details.publicKey, readOnly: true }),
  ];
  if (kind === "wg.interface") fields = interfaceFields();
  if (kind === "gateway") fields = [interfaceSelect()];
  if (kind === "mihomo.rules" && details) {
    fields = [
      textField({ name: "provider", label: "Список правил", value: details.name, readOnly: true, full: true }),
      ruleFields(values(details.rules)),
    ];
  }
  if (kind === "mihomo.domain" || kind === "mihomo.provider") fields = ruleChangeFields(kind);
  if (subscription) fields = subscriptionFields(details.action, details.name, inventory(id).mihomo);
  if (kind === "mihomo.fallback") fields = [fallbackFields(details.group, id)];
  if (kind === "mihomo.peer_exit") fields = [peerExitFields(details, choices)];
  get("plan-fields").replaceChildren(...fields);
  renderPlanInterfaces();
  renderPlanRuleChoices();
  get("editor").showModal();
}

function readPlan() {
  const kind = state.operation;
  const input = new FormData(get("plan-form"));
  const read = (name) => String(input.get(name) || "").trim();
  const hosts = checkedHosts();
  if (!hosts.length) throw new Error("Выберите хотя бы один узел.");
  const plan = { kind, hosts };
  if (kind.startsWith("wg.") || kind === "gateway") plan.interface = read("interface");
  if (kind === "wg.revoke") plan.public_key = read("public_key");
  if (kind === "wg.peer") {
    plan.name = read("name");
    plan.allowed_ips = splitList(read("allowed_ips"));
    plan.endpoint = read("endpoint");
    plan.client_routes = splitList(read("client_routes"));
    plan.dns = splitList(read("dns"));
  }
  if (kind === "wg.interface") {
    plan.addresses = splitList(read("addresses"));
    plan.port = Number(read("port"));
  }
  if (kind === "mihomo.rules") {
    plan.provider = read("provider");
    plan.rules = input.getAll("rule").flatMap(splitRules);
  }
  if (kind === "mihomo.domain" || kind === "mihomo.provider") {
    plan.provider = read("provider");
    const domain = read("domain");
    if (kind === "mihomo.domain" || domain) {
      plan.domain = domain;
      plan.domain_type = read("domain_type");
    }
    if (kind === "mihomo.provider") {
      plan.group = read("group");
      if (input.has("fake_ip")) plan.fake_ip = true;
    }
  }
  if (kind === "mihomo.fallback") {
    plan.group = read("group");
    plan.members = input.getAll("member");
    if (!plan.members.length) throw new Error("Добавьте хотя бы один выход.");
    const current = values(editableFallback(hosts[0], plan.group)?.configured);
    if (plan.members.length === current.length && plan.members.every((name, index) => name === current[index])) {
      throw new Error("Измените состав или порядок выходов.");
    }
    const available = fallbackCandidates(hosts, plan.group);
    if (plan.members.some((name) => !current.includes(name) && !available.includes(name))) {
      throw new Error("Один из выбранных выходов отсутствует на выбранных узлах.");
    }
  }
  if (kind === "mihomo.peer_exit") {
    plan.interface = read("interface");
    plan.public_key = read("public_key");
    plan.peer_exit = read("exit");
    const peer = peerRows().find((item) => item.interface === plan.interface && item.publicKey === plan.public_key);
    const choice = peerExitChoices(peer).find((option) => option.ids.join(",") === hosts.join(","));
    if (!choice) throw new Error("Данные о VPN-выходе изменились. Откройте настройки клиента заново.");
    if (plan.peer_exit === (peerRoute(hosts[0], peer)?.exit || "")) throw new Error("Выберите другой VPN-выход.");
    if (plan.peer_exit && !choice.exits.includes(plan.peer_exit)) throw new Error("Этот выход недоступен на выбранных узлах.");
  }
  if (kind === "mihomo.subscription") {
    plan.action = read("action");
    if (!["route", "fallback", "automatic"].includes(plan.action)) plan.name = read("name");
    const route = read("route");
    if (route) plan.route = route;
    if (plan.action === "upsert") {
      if (input.has("automatic")) {
        if (hosts.some((id) => values(inventory(id).mihomo?.subscriptions).some((item) => item.name === plan.name))) {
          throw new Error("Подписка с таким именем уже существует. Укажите другое имя или замените ссылку в существующей подписке.");
        }
        plan.automatic = true;
      }
      const url = read("url");
      get("subscription-url").value = "";
      const invalidURL = "Укажите HTTPS-ссылку без логина, пароля и фрагмента. Поддерживаются порты 443 и 8443.";
      const parsedURL = URL.canParse(url) ? new URL(url) : null;
      if (!parsedURL || !/^https:\/\/[^/?#]+/iu.test(url) || parsedURL.protocol !== "https:" || !["", "8443"].includes(parsedURL.port) ||
          /^https:\/\/[^/?#]*@/iu.test(url) || /[\\#\s\u0000-\u001f\u007f]/u.test(url)) {
        throw new Error(invalidURL);
      }
      plan.url = url;
    }
    if (plan.action === "select" || plan.action === "fallback") {
      plan.group = read("group");
      if (plan.action === "select") plan.exit = Number(read("exit"));
    }
  }
  return plan;
}

const labels = {
  matched: "Правило совпало",
  rule: "Правило",
  rule_payload: "Поставщик",
  rulePayload: "Поставщик",
  proxy: "Прокси",
  chains: "Цепочка",
  chain: "Цепочка",
  group: "Группа",
  endpoint: "Endpoint",
  hostname: "Домен",
  domain: "Домен",
  source_ip: "Исходный адрес",
  source_port: "Исходный порт",
  destination_ip: "Адрес назначения",
  destination_port: "Порт назначения",
  observed: "Соединение наблюдалось",
  checked_at: "Проверка",
  changed: "Изменено",
  revision: "Ревизия",
  revision_before: "Ревизия до",
  revision_after: "Ревизия после",
  summary: "Описание",
  error: "Ошибка",
  message: "Сообщение",
  status: "Состояние",
  interfaces: "Интерфейсы",
  interface: "Интерфейс",
  public_key: "Публичный ключ",
  present: "Клиент найден на узле",
  addresses: "Адреса",
  allowed_ips: "Allowed IPs",
  provider: "Список правил",
  position: "Позиция в правилах",
  fake_ip: "Fake-IP",
  rules: "Правила",
  backup: "Резервная копия",
  hosts: "Узлы",
  action: "Действие",
  added: "Добавлено",
  removed: "Удалено",
  version: "Версия",
  asset: "Файл релиза",
  sha256: "SHA-256",
  already_installed: "Уже установлен",
  proxy_port: "Порт прокси",
  port: "UDP-порт",
};

function safeDetail(key, value) {
  if (["private_key", "config", "qr", "profile", "preshared_key", "token", "secret"].includes(key)) return undefined;
  if (Array.isArray(value)) return value.map((item) => safeDetail("", item));
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value).map(([name, item]) => [name, safeDetail(name, item)]).filter(([, item]) => item !== undefined));
}

function detailList(data) {
  const list = element("dl", "detail-list");
  for (const [key, value] of data) {
    if (value === undefined || value === null || value === "") continue;
    const detail = element("dd");
    detail.append(value instanceof Node ? value : document.createTextNode(formatScalar(value)));
    list.append(element("dt", "", key), detail);
  }
  return list;
}

function detailBlock(input) {
  const data = safeDetail("", input);
  if (typeof data === "string") return element("p", "", data);
  if (!data || typeof data !== "object") return element("p", "", formatScalar(data));
  const list = detailList(Object.entries(data).map(([key, value]) => {
    let display = value;
    if (key === "status") display = statusTag(value);
    if (key === "checked_at") display = formatDate(value);
    if (["rules", "added", "removed"].includes(key) && Array.isArray(value)) {
      display = element("pre", "", value.map(formatScalar).join("\n") || missing);
    } else if (value && typeof value === "object" && (!Array.isArray(value) || value.some((item) => typeof item === "object"))) {
      display = element("pre", "", JSON.stringify(value, null, 2));
    }
    return [Object.hasOwn(labels, key) ? labels[key] : key, display];
  }));
  return list.childElementCount ? list : element("p", "muted", missing);
}

function setBusy(id, busy, text) {
  const control = get(id);
  control.disabled = busy;
  if (!control.dataset.label) control.dataset.label = control.textContent;
  control.textContent = busy ? text : control.dataset.label;
}

function renderPreview(plan, request) {
  const subscription = request.kind === "mihomo.subscription";
  const summary = get("preview-summary");
  summary.textContent = subscription ? (["upsert", "refresh"].includes(request.action) ? "Узел загрузит выходы по HTTPS после подтверждения." : "") : plan.summary;
  summary.hidden = !summary.textContent;
  const client = get("preview-client");
  client.hidden = request.kind !== "wg.peer";
  client.replaceChildren();
  if (!client.hidden) {
    client.append(element("h3", "", "Клиентский профиль"), detailList([
      ["Endpoint", plan.client_endpoint || request.endpoint],
      ["Маршруты", values(plan.client_routes).length ? plan.client_routes : "Подсети интерфейса"],
      ["DNS", values(plan.client_dns).length ? plan.client_dns : missing],
    ]));
  }
  const hosts = hostsInDisplayOrder(plan.hosts).map((host) => {
    const item = element("article", subscription ? "preview-node subscription-preview" : "preview-node");
    item.append(element("h3", "", hostName(host.id)));
    const revision = subscription ? subscriptionPublicText(host.revision) : host.revision;
    if (revision) item.append(element("p", "mono", "Ревизия " + revision));
    if (subscription) {
      const { route, subscription_count, group, exit_label, automatic, failover_order } = host.summary || {};
      const mihomo = inventory(host.id).mihomo;
      const groups = values(mihomo?.subscription_groups);
      const routes = groups.length ? subscriptionGroupRoutes : subscriptionRoutes;
      item.append(detailList([
        ["Подписка", request.name],
        ["Группа Mihomo", subscriptionPublicText(group || mihomo?.subscription_dedicated_group)],
        ["Выход подписки", subscriptionPublicText(exit_label)],
        ["Автопереключение", automatic === true ? "Включено" : ""],
        ["Порядок переключения", values(failover_order).map(subscriptionPublicText).filter(Boolean).join(" → ")],
        [groups.length ? "Доступность выходов в группах" : "Маршрут управляемых правил", Object.hasOwn(routes, route) ? routes[route] : ""],
        ["Подписок после применения", Number.isInteger(subscription_count) ? subscription_count : null],
      ]));
    } else if (request.kind === "mihomo.peer_exit") {
      const proposed = host.summary || {};
      item.append(detailList([
        ["Интерфейс", proposed.interface],
        ["Адреса клиента", values(proposed.addresses)],
        ["Сейчас", peerExitName(proposed.before)],
        ["После применения", peerExitName(proposed.after)],
        ["Затронуто правил", proposed.affected_rules],
      ]));
    } else if (request.kind === "mihomo.fallback") {
      const proposed = host.summary || {};
      const numbered = (entries) => {
        const list = element("ol", "fallback-preview-order");
        for (const member of values(entries).map(subscriptionPublicText).filter(Boolean)) {
          list.append(element("li", "", member));
        }
        return list;
      };
      item.append(detailList([
        ["Группа", proposed.group],
        ["Сейчас", numbered(proposed.before)],
        ["После применения", numbered(proposed.after)],
      ]));
    } else if (request.kind === "mihomo.domain" || request.kind === "mihomo.provider") {
      const proposed = host.summary || {};
      const details = [
        ["Список правил", proposed.provider],
        ["Группа Mihomo", proposed.group],
        ["Правило", proposed.rule],
        ["Позиция в правилах", proposed.position],
        ["Fake-IP", typeof proposed.fake_ip === "boolean" ? proposed.fake_ip : null],
      ];
      item.append(detailList(details));
      if (request.kind === "mihomo.domain" && !values(proposed.added).length) {
        item.append(element("p", "muted", "Правило уже есть в списке."));
      }
    } else if (host.summary) {
      item.append(detailBlock(host.summary));
    }
    return item;
  });
  get("preview-hosts").replaceChildren(...hosts);
  get("plan-form").hidden = true;
  get("plan-preview").hidden = false;
  get("back-to-form").focus();
}

function operationError(error, kind) {
  const message = errorText(error);
  return kind === "mihomo.subscription" ? subscriptionPublicText(message) || "Операция с подпиской завершилась ошибкой." : message;
}

async function preview(event) {
  event.preventDefault();
  if (state.editorPending) return;
  state.editorPending = true;
  setBusy("request-plan", true, "Проверяем…");
  notice("editor-error");
  try {
    const request = readPlan();
    const pending = api("/api/plans", request);
    if (request.kind === "mihomo.subscription") delete request.url;
    const { id, summary, hosts } = await pending;
    if (typeof id !== "string" || !id) throw new Error("Сервер не вернул идентификатор предпросмотра.");
    state.plan = {
      id,
      summary: request.kind === "mihomo.subscription" ? subscriptionActions[request.action] : summary || operations[request.kind],
    };
    renderPreview({ ...state.plan, hosts }, request);
  } catch (error) {
    notice("editor-error", operationError(error, state.operation));
  } finally {
    state.editorPending = false;
    setBusy("request-plan", false);
  }
}

function backToForm() {
  if (state.editorPending) return;
  state.plan = null;
  get("plan-preview").hidden = true;
  get("plan-form").hidden = false;
  notice("apply-error");
  (get("subscription-url") || get("request-plan")).focus();
}

async function apply() {
  if (state.editorPending || !state.plan) return;
  const { id, summary } = state.plan;
  const operation = state.operation;
  const suggestedName = get("plan-form").elements.namedItem("name")?.value.trim();
  state.editorPending = true;
  setBusy("apply-plan", true, "Применяем…");
  get("back-to-form").disabled = true;
  notice("apply-error");
  try {
    const result = await api("/api/plans/" + encodeURIComponent(id) + "/apply", {});
    const profile = operation === "wg.peer" ? result.profile : undefined;
    delete result.profile;
    get("editor").close();
    openReceipt(publicJob({ kind: operation, summary, ...result }), profile, suggestedName);
    void refresh();
  } catch (error) {
    notice("apply-error", operationError(error, operation));
    void refresh();
  } finally {
    state.editorPending = false;
    setBusy("apply-plan", false);
    get("back-to-form").disabled = false;
  }
}

function clearProfile() {
  get("profile").hidden = true;
  get("profile-controls").replaceChildren();
  const qr = get("profile-qr");
  qr.hidden = true;
  qr.removeAttribute("src");
}

function renderProfile(profile, name) {
  if (!profile) return;
  let config = typeof profile.config === "string" ? profile.config : "";
  const png = typeof profile.qr === "string" && /^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/u.test(profile.qr) ? profile.qr : "";
  if (!config && !png) return;
  const controls = get("profile-controls");
  get("profile").hidden = false;
  if (config) {
    const filename = (name || "wireguard").replace(/[^A-Za-z0-9_-]+/gu, "-").slice(0, 50) || "wireguard";
    const download = button("Скачать .conf", () => {
      if (!config || !get("receipt").open) return;
      const url = URL.createObjectURL(new Blob([config], { type: "application/octet-stream" }));
      const link = element("a");
      link.href = url;
      link.download = filename + ".conf";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      config = "";
      download.disabled = true;
      download.textContent = "Файл выдан";
    }, "button primary compact");
    controls.append(download);
  }
  if (png) {
    const toggle = button("Показать QR-код", () => {
      const qr = get("profile-qr");
      if (qr.hidden) {
        qr.src = png;
        qr.hidden = false;
        toggle.textContent = "Скрыть QR-код";
      } else {
        qr.hidden = true;
        qr.removeAttribute("src");
        toggle.textContent = "Показать QR-код";
      }
      toggle.setAttribute("aria-expanded", String(!qr.hidden));
    });
    toggle.setAttribute("aria-controls", "profile-qr");
    toggle.setAttribute("aria-expanded", "false");
    controls.append(toggle);
  }
}

function openReceipt(job, profile, name) {
  clearProfile();
  notice("receipt-error");
  state.receipt = job;
  const hosts = values(job.hosts);
  const details = detailList([
    ["Операция", operations[job.kind] || job.kind],
    ["Состояние", statusTag(job.status)],
    ["Создана", job.created_at ? formatDate(job.created_at) : ""],
    ["Запись", job.id ? element("code", "", job.id) : null],
    ["Описание", job.summary],
    ["Узлы", hosts.every((host) => typeof host === "string") ? hostsInDisplayOrder(hosts).map(hostName).join(", ") : ""],
    ["Подробности", job.detail || job.error],
  ]);
  const info = get("receipt-info");
  info.replaceChildren(details);
  const result = job.receipt || job.results || job.verification || (hosts.some((item) => typeof item === "object") ? hosts : null);
  if (result) {
    const section = element("section", "receipt-details");
    section.append(element("h3", "", "Результаты по узлам"));
    section.append(detailBlock(Array.isArray(result) ? hostsInDisplayOrder(result) : result));
    info.append(section);
  }
  get("rollback-job").hidden = state.readOnly !== false || Boolean(profile) || !job.id || job.rollbackable !== true;
  renderProfile(profile, name);
  if (!get("receipt").open) get("receipt").showModal();
}

function openRollback() {
  if (!state.receipt?.id) return;
  const { id, kind } = state.receipt;
  notice("rollback-error");
  get("rollback-label").textContent = "Подтвердите откат операции «" + (operations[kind] || kind || id) + "» (" + id + ").";
  get("rollback").showModal();
}

async function rollback() {
  if (state.rollbackPending || !state.receipt?.id) return;
  const job = state.receipt;
  state.rollbackPending = true;
  setBusy("confirm-rollback", true, "Откатываем…");
  notice("rollback-error");
  try {
    const result = await api("/api/jobs/" + encodeURIComponent(job.id) + "/rollback", {});
    get("rollback").close();
    openReceipt(publicJob({ ...job, ...result }));
    void refresh();
  } catch (error) {
    notice("rollback-error", operationError(error, job.kind));
    void refresh();
  } finally {
    state.rollbackPending = false;
    setBusy("confirm-rollback", false);
  }
}

function renderProbeProviders() {
  const host = get("probe-host").value;
  const providers = values(inventory(host).mihomo?.providers);
  const select = get("probe-provider");
  selectOptions(select, providers.map((provider) => [provider.name, provider.name]), "Выберите список");
  if (!select.value && providers.length === 1) select.value = providers[0].name;
}

function probeHosts() {
  if (state.readOnly !== false) return [];
  return state.hosts.filter((host) => {
    const mihomo = inventory(host.id).mihomo;
    return mihomo?.installed === true && values(mihomo.providers).length > 0;
  });
}

function openProbe(host = "", provider = "") {
  const choices = probeHosts().map((item) => [item.id, item.label || item.id]);
  if (!choices.length) return;
  get("probe-form").reset();
  const select = get("probe-host");
  selectOptions(select, choices);
  if (host) select.value = host;
  renderProbeProviders();
  if (provider) get("probe-provider").value = provider;
  notice("probe-error");
  get("probe-result").hidden = true;
  get("probe-result").replaceChildren();
  get("probe").showModal();
}

async function probe(event) {
  event.preventDefault();
  if (state.probePending) return;
  const form = new FormData(get("probe-form"));
  const domain = String(form.get("domain")).trim();
  if (!domain) {
    notice("probe-error", "Укажите домен для проверки.");
    return;
  }
  state.probePending = true;
  setBusy("run-probe", true, "Проверяем…");
  notice("probe-error");
  const result = get("probe-result");
  result.hidden = true;
  try {
    const data = await api("/api/probe", { host: form.get("host"), provider: form.get("provider"), domain });
    result.replaceChildren(detailBlock(data.observation || data.result || data));
    result.hidden = false;
  } catch (error) {
    notice("probe-error", errorText(error));
  } finally {
    state.probePending = false;
    setBusy("run-probe", false);
  }
}

const busyDialogs = new Map([
  ["editor", "editorPending"],
  ["probe", "probePending"],
  ["rollback", "rollbackPending"],
  ["cluster-editor", "clusterPending"],
]);

for (const action of document.querySelectorAll("[data-close]")) {
  action.addEventListener("click", () => {
    const id = action.dataset.close;
    if (!state[busyDialogs.get(id)]) get(id).close();
  });
}
for (const [id, pending] of busyDialogs) {
  get(id).addEventListener("cancel", (event) => {
    if (state[pending]) event.preventDefault();
  });
}
for (const action of document.querySelectorAll("[data-operation]")) {
  action.addEventListener("click", () => openOperation(action.dataset.operation));
}

get("receipt").addEventListener("close", () => {
  clearProfile();
  state.receipt = null;
});
get("editor").addEventListener("close", () => {
  state.plan = null;
  state.operation = "";
  get("plan-fields").replaceChildren();
  get("preview-client").replaceChildren();
  get("preview-hosts").replaceChildren();
});
get("cluster-editor").addEventListener("close", () => {
  get("cluster-form").reset();
  resetClusterKey();
  clearClusterPlan();
  get("cluster-preview-details").replaceChildren();
});
window.addEventListener("pagehide", () => {
  if (get("receipt").open) get("receipt").close();
  if (get("cluster-editor").open) get("cluster-editor").close();
  clusterField("private_key").value = "";
  const url = get("subscription-url");
  if (url) url.value = "";
  clearProfile();
});
window.addEventListener("hashchange", renderShell);
document.addEventListener("visibilitychange", syncMonitoring);
window.setInterval(syncMonitoring, observerRefreshMs);
document.addEventListener("visibilitychange", syncCluster);
window.setInterval(syncCluster, observerRefreshMs);
get("refresh").addEventListener("click", refresh);
get("interface-filter").addEventListener("change", renderPeers);
get("peer-search").addEventListener("input", renderPeers);
get("plan-form").addEventListener("submit", preview);
get("back-to-form").addEventListener("click", backToForm);
get("apply-plan").addEventListener("click", apply);
get("rollback-job").addEventListener("click", openRollback);
get("confirm-rollback").addEventListener("click", rollback);
get("open-probe").addEventListener("click", () => openProbe());
get("probe-host").addEventListener("change", renderProbeProviders);
get("probe-form").addEventListener("submit", probe);
get("start-cluster").addEventListener("click", openClusterWizard);
get("cluster-mode").addEventListener("change", updateClusterMode);
get("cluster-admin-vip").addEventListener("change", updateClusterMode);
clusterField("address").addEventListener("input", resetClusterKey);
clusterField("port").addEventListener("input", resetClusterKey);
get("cluster-probe-key").addEventListener("click", readClusterKey);
get("cluster-confirm-key").addEventListener("change", updateClusterConfirmation);
get("cluster-form").addEventListener("submit", previewCluster);
get("cluster-back").addEventListener("click", () => {
  showClusterForm();
  clusterField("private_key").focus();
});
get("cluster-apply-button").addEventListener("click", applyCluster);

renderShell();
renderHosts();
renderPeers();
renderMihomo();
renderVpnExits();
renderJobs();
void refresh();
