"use strict";

const byId = id => document.getElementById(id);
const grid = byId("domainsGrid");
const addForm = byId("addDomainForm");
const labels = new Map([
    ["valid", "正常"], ["warning", "即将过期"], ["expired", "已过期"],
    ["invalid", "未生效"], ["untrusted", "验证失败"], ["error", "无法访问"],
    ["unknown", "待检查"], ["stale", "数据过期"],
]);
const filters = new Set(labels.keys());
const counts = new Map();
const csrf = document.querySelector('meta[name="csrf-token"]').content;
let domains = [];
let expiredSession = false;
let polling = false;
let writing = false;
let refreshAgain = false;
let revision = 0;
let pollTimer;
let staleTimer;
let pollDelay = 60000;
let dragged = null;
let activeTip = null;

function element(tag, className, text) {
    const el = document.createElement(tag);
    el.className = className;
    if (text != null) el.textContent = text;
    return el;
}

for (const [status, label] of labels) {
    const item = element("div", "stat-card");
    const count = element("span", "stat-count", 0);
    counts.set(status, count);
    item.append(element("span", "stat-dot status-" + status), count,
        element("span", "stat-label", label));
    byId("statsBar").append(item);
    const option = element("label", "checkbox-item");
    const input = element("input", "");
    input.type = "checkbox";
    input.value = status;
    input.checked = true;
    input.addEventListener("change", () => {
        if (input.checked) filters.add(status);
        else filters.delete(status);
        render();
    });
    option.append(input, label);
    byId("filters").append(option);
}

function showError(message) {
    byId("errorText").textContent = message;
    byId("refreshError").hidden = !message;
    byId("relogin").hidden = !expiredSession;
}

async function api(path, method = "GET", data) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 25000);
    try {
        const response = await fetch("/api/domains" + path, {
            method, signal: controller.signal, cache: "no-store",
            headers: {"X-CSRFToken": csrf, "Content-Type": "application/json"},
            body: data ? JSON.stringify(data) : undefined,
        });
        if (response.status === 401 || response.redirected) {
            expiredSession = true;
            clearTimeout(pollTimer);
            clearTimeout(staleTimer);
            domains = [];
            render();
            byId("refresh").disabled = true;
            if (addForm) {
                closeModal();
                byId("add").disabled = true;
            }
            showError("登录已失效，请重新登录。");
            throw new Error("登录已失效");
        }
        const result = await response.json();
        if (!response.ok || result.success === false) {
            throw new Error(result.error || "请求失败");
        }
        return result;
    } finally {
        clearTimeout(timer);
    }
}

function dateText(value) {
    return value ? new Date(value).toLocaleString("zh-CN", {hour12: false}) : "未知";
}

function detail(parent, label, text, prefix = "info") {
    const row = element("div", prefix + "-row");
    const value = element("span", prefix + "-value", text);
    value.title = text;
    row.append(element("span", prefix + "-label", label), value);
    parent.append(row);
}

function hideStatusTip() {
    if (activeTip) activeTip.hidden = true;
    activeTip = null;
}

function positionStatusTip() {
    if (!activeTip) return;
    // Fixed positioning keeps the tip out of the layout and the card's overflow clip.
    const rect = activeTip.previousElementSibling.getBoundingClientRect();
    if (rect.bottom <= 0 || rect.top >= window.innerHeight) return hideStatusTip();
    activeTip.style.right = (document.documentElement.clientWidth - rect.right) + "px";
    const height = activeTip.offsetHeight;
    const above = rect.bottom + 8 + height > window.innerHeight && rect.top >= height + 8;
    activeTip.classList.toggle("above", above);
    activeTip.style.top = (above ? rect.top - 8 - height : rect.bottom + 8) + "px";
}

function addStatusTip(trigger, id, message) {
    const tip = element("span", "status-tip", message);
    tip.id = "status-tip-" + id;
    tip.setAttribute("role", "tooltip");
    tip.hidden = true;
    trigger.after(tip);
    trigger.tabIndex = 0;
    trigger.setAttribute("aria-describedby", tip.id);

    function show() {
        if (dragged) return;
        hideStatusTip();
        activeTip = tip;
        tip.hidden = false;
        positionStatusTip();
    }

    function hide() {
        if (activeTip === tip) hideStatusTip();
    }

    trigger.addEventListener("mouseenter", show);
    trigger.addEventListener("mouseleave", hide);
    trigger.addEventListener("focus", show);
    trigger.addEventListener("blur", hide);
}

window.addEventListener("resize", positionStatusTip);
window.addEventListener("scroll", positionStatusTip);
document.addEventListener("keydown", e => {
    if (e.key === "Escape") hideStatusTip();
});

function cardFor(domain, draggable) {
    const card = byId("card").content.firstElementChild.cloneNode(true);
    const find = selector => card.querySelector(selector);
    card.dataset.id = domain.id;
    card.draggable = draggable;
    find("[data-handle]").hidden = !draggable;
    const name = find(".domain-name");
    name.textContent = name.title = domain.domain_name;
    const remove = find(".card-actions button");
    if (remove) {
        remove.disabled = writing;
        remove.addEventListener("click", () => {
            if (confirm("确定删除 " + domain.domain_name + " 吗？")) {
                save("/" + domain.id, "DELETE");
            }
        });
    }
    const badge = find(".domain-badge");
    const kind = domain.target_type;
    badge.textContent = String(kind).toUpperCase();
    if (["dns", "ip", "cname"].includes(kind)) badge.classList.add("badge-" + kind);
    const target = find("[data-target]");
    target.textContent = target.title = (kind === "dns" ? "" : domain.target_value || "") +
        (domain.port !== 443 ? ":" + domain.port : "");
    const proxy = find("[data-proxy]");
    proxy.hidden = !domain.has_proxy;
    proxy.title = domain.proxy || "通过代理连接";
    const status = labels.has(domain.status) ? domain.status : "unknown";
    find(".status-indicator").classList.add("status-" + status);
    find("[data-status]").textContent = labels.get(status);
    const problem = domain.error || domain.verification_error ||
        (domain.hostname_valid === false && "证书与访问的主机名不匹配");
    if (problem && status !== "stale") {
        addStatusTip(find(".status-value"), domain.id, problem);
    }
    const details = find("[data-details]");
    const progress = find(".progress-container");
    progress.hidden = !domain.expiry_date || status === "stale";
    if (domain.expiry_date && status !== "stale") {
        const statusOf = value => value == null ? "未检查" : value ? "通过" : "失败";
        detail(details, "有效期", labels.get(domain.date_status) || "未知");
        detail(details, "主机名 / 信任链", statusOf(domain.hostname_valid) + " / " + statusOf(domain.chain_valid));
        detail(details, "生效时间", dateText(domain.start_date));
        detail(details, "到期时间", dateText(domain.expiry_date));
        detail(details, "剩余天数", domain.days_remaining + " 天");
        const percent = Math.min(100, Math.max(0, Number(domain.percentage) || 0));
        find("[data-percent]").textContent = percent.toFixed(1) + "%";
        const bar = find(".progress-fill");
        bar.style.width = percent + "%";
        bar.style.backgroundColor = status === "valid" ? "#10b981" : status === "warning" ? "#f59e0b" : "#9ca3af";
        const issuer = find(".issuer-info");
        issuer.hidden = false;
        detail(issuer, "证书通用名", domain.subject_cn || "未知", "issuer-info");
        detail(issuer, "签发机构", domain.issuer_o || "未知", "issuer-info");
        detail(issuer, "签发者通用名", domain.issuer_cn || "未知", "issuer-info");
    }
    find(".last-check").textContent = domain.checked_at ? "检查时间 " + dateText(domain.checked_at) : "等待检查结果";
    return card;
}

function render() {
    hideStatusTip();
    const totals = new Map();
    for (const d of domains) totals.set(d.status, (totals.get(d.status) || 0) + 1);
    for (const [key, count] of counts) count.textContent = totals.get(key) || 0;
    const query = byId("searchInput").value.trim().toLowerCase();
    const rows = domains.filter(d => filters.has(d.status) &&
        [d.domain_name, d.subject_cn, d.issuer_o, d.issuer_cn].some(v => (v || "").toLowerCase().includes(query)));
    const [field, order] = byId("sort").value.split("-");
    if (field !== "custom") {
        rows.sort((a, b) => {
            if (a[field] == null || b[field] == null) return Number(a[field] == null) - Number(b[field] == null);
            let diff;
            if (field === "expiry_date") diff = Date.parse(a[field]) - Date.parse(b[field]);
            else if (field === "percentage") diff = a[field] - b[field];
            else diff = a[field].localeCompare(b[field]);
            return order === "asc" ? diff : -diff;
        });
    }
    const draggable = Boolean(addForm) && !writing && field === "custom" && !query &&
        filters.size === labels.size && rows.length === domains.length;
    grid.classList.toggle("empty", !rows.length);
    grid.replaceChildren(...rows.map(row => cardFor(row, draggable)));
    if (!rows.length && !expiredSession) {
        grid.append(element("div", "empty-state", domains.length ? "没有符合筛选条件的域名" : "暂无监控域名"));
    }
}

function stale(reason) {
    if (expiredSession) return;
    domains = domains.map(d => ({...d, status: "stale"}));
    showError(reason);
    render();
}

async function refresh(initial = false) {
    if (expiredSession) return;
    if (polling || writing || dragged) {
        refreshAgain = true;
        return;
    }
    clearTimeout(pollTimer);
    refreshAgain = false;
    polling = true;
    byId("refresh").disabled = true;
    const version = revision;
    try {
        if (initial) {
            const config = await api("");
            if (version !== revision || expiredSession) return;
            domains = config;
            render();
        }
        const data = await api("/check-all", "POST");
        if (version !== revision || expiredSession || dragged) {
            refreshAgain = true;
            return;
        }
        if (!Array.isArray(data.results)) throw new Error("返回数据不完整");
        domains = data.results;
        // Reuse in-flight work before its cached result expires, even for large batches.
        pollDelay = domains.some(d => d.status === "unknown") ? 5000 : 60000;
        showError("");
        render();
        clearTimeout(staleTimer);
        staleTimer = setTimeout(() => stale("检查结果已过期，请刷新。"), 95000);
    } catch (error) {
        pollDelay = 60000;
        if (version === revision) stale("刷新失败，当前数据可能已过期。" + error.message);
    } finally {
        polling = false;
        byId("refresh").disabled = expiredSession;
        if (!expiredSession && !writing && !dragged) {
            pollTimer = setTimeout(refresh, refreshAgain ? 0 : pollDelay);
        } else {
            refreshAgain = true;
        }
    }
}

async function save(path, method, data) {
    if (writing || expiredSession) return;
    writing = true;
    revision++;
    const error = byId(path === "" ? "addError" : "actionError");
    error.textContent = "";
    const submit = addForm.querySelector('button[type="submit"]');
    submit.disabled = true;
    try {
        await api(path, method, data);
        if (path === "") closeModal();
        if (method === "DELETE") domains = domains.filter(d => "/" + d.id !== path);
        refreshAgain = true;
    } catch (e) {
        error.textContent = e.message;
        if (path === "/reorder") refreshAgain = true;
    } finally {
        writing = false;
        submit.disabled = false;
        render();
        if (refreshAgain) refresh();
    }
}

grid.addEventListener("dragstart", e => {
    const card = e.target.closest(".card");
    if (!card?.draggable || writing) return e.preventDefault();
    hideStatusTip();
    dragged = card;
    card.classList.add("dragging");
    e.dataTransfer.setData("text/plain", card.dataset.id);
    e.dataTransfer.effectAllowed = "move";
});
grid.addEventListener("dragover", e => {
    if (dragged) e.preventDefault();
});
grid.addEventListener("drop", e => {
    e.preventDefault();
    const destination = e.target.closest(".card");
    if (!dragged || !destination || destination === dragged || !grid.contains(dragged)) return;
    const order = domains.map(d => d.id);
    const source = order.indexOf(Number(dragged.dataset.id));
    const target = order.indexOf(Number(destination.dataset.id));
    dragged.classList.remove("dragging");
    dragged = null;
    if (source < 0 || target < 0) return;
    order.splice(target, 0, ...order.splice(source, 1));
    save("/reorder", "POST", {order});
});
document.addEventListener("dragend", () => {
    if (dragged) dragged.classList.remove("dragging");
    dragged = null;
    if (refreshAgain && !writing) refresh();
});

function targetChanged() {
    const kind = byId("targetType").value;
    const input = byId("targetValue");
    byId("targetValueGroup").hidden = input.disabled = kind === "dns";
    input.required = kind === "ip";
    byId("targetValueLabel").textContent = kind === "ip" ? "IP 地址" : "CNAME 记录（留空自动解析）";
    input.placeholder = kind === "ip" ? "192.168.1.1" : "cdn.example.com";
    input.value = "";
}

function closeModal() {
    byId("addModal").classList.remove("active");
    addForm.reset();
    targetChanged();
    byId("addError").textContent = "";
}

if (addForm) {
    byId("add").onclick = () => {
        byId("addModal").classList.add("active");
        byId("domainName").focus();
    };
    byId("cancelAdd").onclick = byId("closeAdd").onclick = closeModal;
    byId("addModal").onclick = e => {
        if (e.target === e.currentTarget) closeModal();
    };
    document.addEventListener("keydown", e => { if (e.key === "Escape") closeModal(); });
    byId("targetType").onchange = targetChanged;
    addForm.onsubmit = e => {
        e.preventDefault();
        save("", "POST", Object.fromEntries(new FormData(addForm)));
    };
}

byId("searchInput").oninput = byId("sort").onchange = render;
byId("refresh").onclick = () => refresh();
refresh(true);
