"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// main/modules/local_proxy.ts
var local_proxy_exports = {};
__export(local_proxy_exports, {
  getLocalProxyStatus: () => getLocalProxyStatus,
  getProxyCertificateStatus: () => getProxyCertificateStatus,
  repairProxyCertificateAuthority: () => repairProxyCertificateAuthority,
  rotateProxyCertificateAuthority: () => rotateProxyCertificateAuthority,
  startLocalProxy: () => startLocalProxy,
  stopLocalProxy: () => stopLocalProxy,
  uninstallProxyCertificateAuthority: () => uninstallProxyCertificateAuthority,
  updateLocalProxyPolicy: () => updateLocalProxyPolicy
});
module.exports = __toCommonJS(local_proxy_exports);
var import_electron5 = require("electron");
var import_node_child_process = require("node:child_process");
var import_node_fs3 = require("node:fs");
var import_node_crypto = require("node:crypto");
var import_node_events = require("node:events");
var http = __toESM(require("node:http"));
var http2 = __toESM(require("node:http2"));
var https = __toESM(require("node:https"));
var net = __toESM(require("node:net"));
var import_node_path5 = require("node:path");
var tls = __toESM(require("node:tls"));
var import_node_zlib = require("node:zlib");

// main/modules/native_loader.ts
var import_path = require("path");
var import_fs = require("fs");

// main/modules/runtime.ts
var import_node_os = require("node:os");
var import_node_path = require("node:path");
var electronApp = null;
try {
  const electron = require("electron");
  if (electron && typeof electron === "object") electronApp = electron.app || null;
} catch {
  electronApp = null;
}
function isPackagedRuntime() {
  return process.env.PS_SYSTEM_BROKER_PACKAGED === "1" || electronApp?.isPackaged === true;
}
function runtimeResourcesPath() {
  return process.env.PS_RESOURCES_PATH || (typeof process.resourcesPath === "string" ? process.resourcesPath : "") || (0, import_node_path.join)((0, import_node_path.dirname)(runtimeExecutablePath()), "resources");
}
function runtimeExecutablePath() {
  return process.env.PS_EXECUTABLE_PATH || electronApp?.getPath?.("exe") || process.execPath;
}
function runtimePath(name) {
  if (name === "exe") return runtimeExecutablePath();
  if (name === "userData" && process.env.PS_USER_DATA_PATH) return process.env.PS_USER_DATA_PATH;
  const electronPath = electronApp?.getPath?.(name);
  if (electronPath) return electronPath;
  if (name === "temp") return (0, import_node_os.tmpdir)();
  return (0, import_node_path.join)(process.env.ProgramData || "C:\\ProgramData", "PersonalSafer");
}

// main/modules/native_loader.ts
var cachedAddon = null;
var loadAttempted = false;
function getAddonPath() {
  let relativePath;
  if (isPackagedRuntime()) {
    relativePath = (0, import_path.join)(runtimeResourcesPath(), "native", "personal_safer.node");
  } else {
    relativePath = (0, import_path.join)(__dirname, "..", "..", "..", "native", "build", "Release", "personal_safer.node");
  }
  if ((0, import_fs.existsSync)(relativePath)) {
    return relativePath;
  }
  const alternativePaths = [
    (0, import_path.join)(__dirname, "..", "..", "..", "native", "build", "Debug", "personal_safer.node"),
    (0, import_path.join)(__dirname, "personal_safer.node")
  ];
  for (const altPath of alternativePaths) {
    if ((0, import_fs.existsSync)(altPath)) {
      return altPath;
    }
  }
  return null;
}
function loadAddon() {
  if (loadAttempted) {
    return cachedAddon ? { success: true } : { success: false, error: "\u63D2\u4EF6\u52A0\u8F7D\u5931\u8D25\uFF0C\u4E4B\u524D\u5DF2\u5C1D\u8BD5\u8FC7" };
  }
  loadAttempted = true;
  try {
    const addonPath = getAddonPath();
    if (!addonPath) {
      return {
        success: false,
        error: "\u672A\u627E\u5230 personal_safer.node \u6587\u4EF6"
      };
    }
    const addon = require(addonPath);
    cachedAddon = addon;
    return { success: true };
  } catch (err) {
    const errorMessage = err?.message || String(err);
    console.warn("[NativeLoader] \u539F\u751F\u63D2\u4EF6\u52A0\u8F7D\u5931\u8D25\uFF0C\u6570\u636E\u6E90\u4E0D\u53EF\u7528:", errorMessage);
    return {
      success: false,
      error: errorMessage
    };
  }
}
function getAddon() {
  if (!cachedAddon) {
    loadAddon();
  }
  return cachedAddon;
}
function isAddonLoaded() {
  return !!cachedAddon;
}

// main/modules/dlp_events.ts
var import_electron4 = require("electron");

// main/modules/quarantine_catalog.ts
var import_electron = require("electron");

// main/modules/dlp_tip.ts
var import_electron2 = require("electron");
var tipWindow = null;
function tipHtml(payload) {
  const data = JSON.stringify({
    title: String(payload.title || "DLP \u62E6\u622A\u63D0\u793A"),
    message: String(payload.message || "\u64CD\u4F5C\u5DF2\u88AB\u5B89\u5168\u7B56\u7565\u963B\u6B62\u3002"),
    durationSeconds: Math.min(Math.max(Number(payload.durationSeconds) || 30, 1), 300)
  }).replace(/</g, "\\u003c");
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}html,body{width:100%;height:100%;margin:0;overflow:hidden;background:transparent;font-family:"Microsoft YaHei UI","Segoe UI",sans-serif;letter-spacing:0}
.tip{height:100%;display:grid;grid-template-rows:auto 1fr auto;border:1px solid #48566b;border-top:3px solid #d95d68;border-radius:6px;background:#151d2b;color:#e6edf5;box-shadow:0 12px 36px rgba(0,0,0,.46)}
header{min-height:48px;display:grid;grid-template-columns:26px minmax(0,1fr) 32px;align-items:center;gap:9px;padding:0 11px 0 13px;border-bottom:1px solid #29354a}
.mark{width:23px;height:23px;display:grid;place-items:center;border-radius:50%;background:#b94551;color:#fff;font-size:14px;font-weight:700}
h1{margin:0;font-size:14px;font-weight:650;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
button{width:32px;height:32px;padding:0;border:0;background:transparent;color:#aab6c5;font-size:22px;line-height:1;cursor:pointer}button:hover{color:#fff}button:focus-visible{outline:2px solid #59c2df;outline-offset:0}
main{min-height:0;padding:13px 16px 9px;color:#c9d3df;font-size:12px;line-height:1.55;overflow-wrap:anywhere;overflow:auto;white-space:pre-wrap}
footer{height:34px;display:flex;align-items:center;justify-content:space-between;padding:0 15px;border-top:1px solid #29354a;background:#111927;color:#8fa0b3;font-size:11px}
.bar{position:absolute;left:0;bottom:0;height:2px;background:#59c2df;animation:drain linear forwards}
@keyframes drain{from{width:100%}to{width:0}}
</style></head><body><section class="tip" role="alert" aria-live="assertive">
<header><span class="mark" aria-hidden="true">!</span><h1 id="title"></h1><button type="button" title="\u5173\u95ED" aria-label="\u5173\u95ED">\xD7</button></header>
<main id="message"></main><footer><span>PersonalSafer</span><span id="countdown"></span></footer><div class="bar"></div>
</section><script>
const payload=${data};let remaining=payload.durationSeconds;
document.getElementById('title').textContent=payload.title;document.getElementById('message').textContent=payload.message;
const countdown=document.getElementById('countdown');const render=()=>countdown.textContent=remaining+' \u79D2\u540E\u81EA\u52A8\u5173\u95ED';render();
document.querySelector('.bar').style.animationDuration=payload.durationSeconds+'s';
document.querySelector('button').addEventListener('click',()=>window.close());
const timer=setInterval(()=>{remaining-=1;render();if(remaining<=0){clearInterval(timer);window.close()}},1000);
</script></body></html>`;
}
function positionTip(window) {
  const { workArea } = import_electron2.screen.getPrimaryDisplay();
  const [width, height] = window.getSize();
  window.setPosition(
    workArea.x + workArea.width - width - 16,
    workArea.y + workArea.height - height - 16,
    false
  );
}
function showDlpTip(payload) {
  if (tipWindow && !tipWindow.isDestroyed()) tipWindow.destroy();
  tipWindow = new import_electron2.BrowserWindow({
    width: 410,
    height: 190,
    show: false,
    frame: false,
    transparent: true,
    resizable: false,
    minimizable: false,
    maximizable: false,
    fullscreenable: false,
    skipTaskbar: true,
    alwaysOnTop: true,
    autoHideMenuBar: true,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });
  tipWindow.setMenu(null);
  tipWindow.setAlwaysOnTop(true, "status");
  tipWindow.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true });
  tipWindow.once("closed", () => {
    tipWindow = null;
  });
  tipWindow.webContents.once("did-finish-load", () => {
    if (!tipWindow || tipWindow.isDestroyed()) return;
    positionTip(tipWindow);
    tipWindow.showInactive();
  });
  void tipWindow.loadURL(`data:text/html;charset=UTF-8,${encodeURIComponent(tipHtml(payload))}`);
}

// main/modules/persistent_event_queue.ts
var import_electron3 = require("electron");
var import_node_fs = require("node:fs");
var import_node_path2 = require("node:path");
var QUEUE_DIR = "dlp-queue";
var SNAPSHOT_FILE = "snapshot.json";
var JOURNAL_FILE = "journal.ndjson";
var COMPACT_EVERY_RECORDS = 128;
var COMPACT_FILE_BYTES = 1024 * 1024;
var initialized = false;
var appendedSinceCompact = 0;
function getQueueDir() {
  return (0, import_node_path2.join)(import_electron3.app.getPath("userData"), QUEUE_DIR);
}
function getSnapshotPath() {
  return (0, import_node_path2.join)(getQueueDir(), SNAPSHOT_FILE);
}
function getJournalPath() {
  return (0, import_node_path2.join)(getQueueDir(), JOURNAL_FILE);
}
function ensureQueueDir() {
  (0, import_node_fs.mkdirSync)(getQueueDir(), { recursive: true });
}
function writeAtomicJson(path, data) {
  const temp = `${path}.tmp`;
  (0, import_node_fs.writeFileSync)(temp, JSON.stringify(data, null, 2), "utf8");
  (0, import_node_fs.renameSync)(temp, path);
}
function shouldCompactJournal() {
  if (appendedSinceCompact >= COMPACT_EVERY_RECORDS) {
    return true;
  }
  if (!(0, import_node_fs.existsSync)(getJournalPath())) {
    return false;
  }
  try {
    return (0, import_node_fs.statSync)(getJournalPath()).size >= COMPACT_FILE_BYTES;
  } catch {
    return false;
  }
}
function appendJournalRecord(record) {
  ensureQueueDir();
  (0, import_node_fs.appendFileSync)(getJournalPath(), `${JSON.stringify(record)}
`, "utf8");
  appendedSinceCompact++;
}
function trimEvents(events2, maxEvents) {
  if (events2.length <= maxEvents) {
    return events2;
  }
  const pending = events2.filter((event) => event.state !== "sent");
  if (pending.length >= maxEvents) {
    return pending.slice(pending.length - maxEvents);
  }
  const sentBudget = maxEvents - pending.length;
  const sent = events2.filter((event) => event.state === "sent");
  return [...sent.slice(Math.max(0, sent.length - sentBudget)), ...pending];
}
function createPersistedEvent(base) {
  return {
    ...base,
    state: "pending",
    retryCount: 0,
    firstAttemptAt: null,
    lastAttemptAt: null,
    ackAt: null,
    nextAttemptAt: null,
    leaseId: null,
    leaseExpireAt: null,
    error: null,
    lastHttpStatus: null,
    lastRemoteId: null,
    sinkStates: {}
  };
}
function appendPersistentEvent(event, currentEvents, nextId2, maxEvents) {
  if (!initialized) {
    return;
  }
  appendJournalRecord({ op: "append", event });
  if (shouldCompactJournal()) {
    compactPersistentEventQueue(currentEvents, nextId2, maxEvents);
  }
}
function compactPersistentEventQueue(currentEvents, nextId2, maxEvents) {
  if (!initialized) {
    return;
  }
  ensureQueueDir();
  const snapshotEvents = trimEvents(currentEvents.slice(), maxEvents);
  writeAtomicJson(getSnapshotPath(), {
    nextId: nextId2,
    events: snapshotEvents,
    updatedAt: (/* @__PURE__ */ new Date()).toISOString()
  });
  (0, import_node_fs.writeFileSync)(getJournalPath(), "", "utf8");
  appendedSinceCompact = 0;
}

// main/modules/dlp_events.ts
var MAX_EVENTS = 5e3;
var events = [];
var nextId = 1;
var persistenceInitialized = false;
var lastAlertKey = "";
var lastAlertAt = 0;
function isBlockingAction(action) {
  return ["block", "blocked", "quarantine", "quarantined"].includes(action.toLowerCase());
}
function blockedAlertForEvent(event) {
  const endpoint = event.type.split("_", 1)[0];
  if (["usb", "clipboard", "print", "screenshot", "registry"].includes(endpoint)) {
    return {
      title: "Endpoint operation blocked",
      message: `PersonalSafer blocked an endpoint operation by policy: ${event.details}`,
      moduleName: endpoint
    };
  }
  const isNetwork = event.type.includes("network") || event.type.includes("http") || event.type.includes("sni") || event.details.startsWith("domain:");
  if (isNetwork) {
    return {
      title: "\u7F51\u7EDC\u8BBF\u95EE\u5DF2\u62E6\u622A",
      message: `PersonalSafer \u5DF2\u6309 DLP \u7B56\u7565\u963B\u6B62\u8BBF\u95EE\uFF1A${event.details}`,
      moduleName: "netproxy"
    };
  }
  return {
    title: "\u654F\u611F\u6587\u4EF6\u4F20\u8F93\u5DF2\u62E6\u622A",
    message: `PersonalSafer \u68C0\u6D4B\u5230\u654F\u611F\u5185\u5BB9\u5E76\u963B\u6B62\u4E86\u6587\u4EF6\u4F20\u8F93\uFF1A${event.details}`,
    moduleName: "fileaudit"
  };
}
function emitBlockedAlert(event) {
  if (!isBlockingAction(event.action)) return;
  const now = Date.now();
  const key = `${event.type}|${event.details}`;
  if (key === lastAlertKey && now - lastAlertAt < 5e3) return;
  lastAlertKey = key;
  lastAlertAt = now;
  const alert = blockedAlertForEvent(event);
  try {
    getAddon()?.debugLog?.(
      alert.moduleName,
      `blocked type=${event.type} process=${event.processName} details=${event.details}`
    );
  } catch {
  }
  showDlpTip({ title: alert.title, message: alert.message, durationSeconds: 30 });
}
function push(e) {
  events.push(e);
  if (events.length > MAX_EVENTS) events.splice(0, events.length - MAX_EVENTS);
  if (persistenceInitialized) {
    appendPersistentEvent(e, events, nextId, MAX_EVENTS);
  }
  emitBlockedAlert(e);
}
function mirrorNetAudit(addon, ev, processName) {
  const eventType = ev.type === "http_request" ? 7 : ev.type === "http_response" ? 8 : ev.type === "ftp_command" ? 9 : ev.type === "sni_capture" ? 12 : ev.type === "network_disconnect" ? 6 : 6;
  try {
    addon?.audit?.net_audit?.logEvent?.(
      eventType,
      processName,
      ev.url || ev.sniDomain || `${ev.remoteAddress || ""}:${ev.remotePort || 0}`,
      ev.processId || 0,
      ev.remotePort || 0,
      ev.localPort || 0,
      ev.protocol || 0,
      ev.action || "logged",
      ev.timestampMs || 0
    );
  } catch {
  }
}
function recordExternalNetEvent(ev) {
  const addon = getAddon();
  const processName = ev?.processName || "local_proxy";
  mirrorNetAudit(addon, ev, processName);
  push(createPersistedEvent({
    id: nextId++,
    type: ev?.type || "network_connect",
    action: ev?.action || "logged",
    processName,
    pid: Number.isFinite(Number(ev?.processId)) ? Number(ev.processId) : process.pid,
    timestamp: ev?.timestamp || (/* @__PURE__ */ new Date()).toISOString(),
    details: ev?.details || ev?.url || ev?.sniDomain || `${ev?.remoteAddress || ""}:${ev?.remotePort || 0}`
  }));
}

// main/modules/policy_matrix.ts
function values(value, limit = 256) {
  return Array.isArray(value) ? value.map((item) => String(item).trim()).filter(Boolean).slice(0, limit) : [];
}
function lowerSet(items) {
  return new Set(items.map((item) => item.toLowerCase()));
}
function normalizeUnifiedPolicyRules(value) {
  if (!Array.isArray(value)) return [];
  return value.slice(0, 256).map((raw, index) => ({
    id: String(raw?.id || `rule-${index + 1}`).trim().slice(0, 64),
    name: String(raw?.name || raw?.id || `Rule ${index + 1}`).trim().slice(0, 128),
    enabled: raw?.enabled !== false,
    priority: Math.min(Math.max(Number(raw?.priority) || 0, -1e5), 1e5),
    subjects: {
      userSids: values(raw?.subjects?.userSids),
      userNames: values(raw?.subjects?.userNames),
      groupSids: values(raw?.subjects?.groupSids),
      groupNames: values(raw?.subjects?.groupNames),
      sessionIds: Array.isArray(raw?.subjects?.sessionIds) ? raw.subjects.sessionIds.map(Number).filter(Number.isInteger).slice(0, 256) : [],
      processNames: values(raw?.subjects?.processNames),
      publishers: values(raw?.subjects?.publishers),
      processHashes: values(raw?.subjects?.processHashes).map((item) => item.toLowerCase()),
      integrityLevels: values(raw?.subjects?.integrityLevels),
      signatureTrusted: typeof raw?.subjects?.signatureTrusted === "boolean" ? raw.subjects.signatureTrusted : void 0
    },
    channels: values(raw?.channels),
    directions: values(raw?.directions),
    classifications: values(raw?.classifications),
    minimumClassificationLevel: Number.isFinite(Number(raw?.minimumClassificationLevel)) ? Math.min(Math.max(Number(raw.minimumClassificationLevel), 0), 10) : void 0,
    action: ["allow", "audit", "block", "quarantine"].includes(raw?.action) ? raw.action : "audit"
  })).sort((left, right) => right.priority - left.priority || left.id.localeCompare(right.id));
}
function selectorMatches(rule, context) {
  const subject = rule.subjects;
  const identity = context.identity;
  const processName = (identity?.processName || context.processName || "").toLowerCase();
  const match = (configured, actual) => {
    if (!configured?.length) return true;
    return !!actual && lowerSet(configured).has(actual.toLowerCase());
  };
  if (!match(subject.userSids, identity?.userSid)) return false;
  if (!match(subject.userNames, identity?.userName)) return false;
  if (subject.groupSids?.length) {
    const actualGroups = lowerSet(identity?.groupSids || []);
    if (!subject.groupSids.some((sid) => actualGroups.has(sid.toLowerCase()))) return false;
  }
  if (subject.groupNames?.length) {
    const actualGroups = lowerSet(identity?.groupNames || []);
    if (!subject.groupNames.some((name) => actualGroups.has(name.toLowerCase()))) return false;
  }
  if (subject.sessionIds?.length && (identity?.sessionId === void 0 || !subject.sessionIds.includes(identity.sessionId))) return false;
  if (!match(subject.processNames, processName)) return false;
  if (!match(subject.publishers, identity?.publisher)) return false;
  if (!match(subject.processHashes, identity?.sha256)) return false;
  if (!match(subject.integrityLevels, identity?.integrityLevel)) return false;
  if (subject.signatureTrusted !== void 0 && identity?.signatureTrusted !== subject.signatureTrusted) return false;
  return true;
}
function evaluateUnifiedPolicy(rulesValue, context, fallback) {
  const rules = normalizeUnifiedPolicyRules(rulesValue);
  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (rule.channels.length && !lowerSet(rule.channels).has(context.channel.toLowerCase())) continue;
    if (rule.directions.length && !lowerSet(rule.directions).has(String(context.direction || "").toLowerCase())) continue;
    const classification = context.classification;
    if (rule.classifications.length && (!classification || !lowerSet(rule.classifications).has(classification.label.toLowerCase()))) continue;
    if (rule.minimumClassificationLevel !== void 0 && (!classification || classification.level < rule.minimumClassificationLevel)) continue;
    if (!selectorMatches(rule, context)) continue;
    return {
      action: rule.action,
      ruleId: rule.id,
      ruleName: rule.name,
      explanation: `rule:${rule.id};priority:${rule.priority};channel:${context.channel};direction:${context.direction || "unknown"}`
    };
  }
  return { action: fallback, explanation: `default:${fallback}` };
}

// main/modules/process_identity.ts
var import_node_path3 = require("node:path");
var import_node_path4 = require("node:path");
var import_node_fs2 = require("node:fs");
var CACHE_TTL_MS = 5 * 6e4;
var unavailableCacheTtlMs = 5e3;
var cache = /* @__PURE__ */ new Map();
var SID_CACHE_TTL_MS = 24 * 60 * 6e4;
var sidCache = null;
function sidCachePath() {
  return (0, import_node_path4.join)(runtimePath("userData"), "config", "identity-sid-cache.json");
}
function loadSidCache() {
  if (sidCache) return sidCache;
  try {
    const parsed = (0, import_node_fs2.existsSync)(sidCachePath()) ? JSON.parse((0, import_node_fs2.readFileSync)(sidCachePath(), "utf8")) : {};
    sidCache = parsed && parsed.version === 1 && parsed.entries ? parsed.entries : {};
  } catch {
    sidCache = {};
  }
  return sidCache;
}
function saveSidCache() {
  if (!sidCache) return;
  const path = sidCachePath();
  (0, import_node_fs2.mkdirSync)((0, import_node_path4.dirname)(path), { recursive: true });
  const temporary = `${path}.tmp`;
  (0, import_node_fs2.writeFileSync)(temporary, JSON.stringify({ version: 1, entries: sidCache }, null, 2), "utf8");
  (0, import_node_fs2.renameSync)(temporary, path);
}
function resolveSidName(sid) {
  if (!sid) return void 0;
  const entries = loadSidCache();
  const key = sid.toUpperCase();
  const cached = entries[key];
  if (cached && Date.now() - cached.resolvedAt < SID_CACHE_TTL_MS) return cached.name;
  try {
    const result = getAddon()?.dlp?.identity_resolver?.resolveSidName?.(sid);
    if (result?.available && result.name) {
      entries[key] = { name: String(result.name), resolvedAt: Date.now() };
      saveSidCache();
      return entries[key].name;
    }
  } catch {
  }
  return cached?.name;
}
function normalizedName(value) {
  return String(value || "").trim().toLowerCase();
}
function resolveProcessIdentity(processId, expectedProcessName = "") {
  const pid = Number(processId) >>> 0;
  const expected = normalizedName(expectedProcessName);
  const cached = cache.get(pid);
  if (cached && cached.expiresAt > Date.now()) {
    const cachedName = normalizedName(cached.identity.processName);
    if (!expected || !cachedName || cachedName === expected) return cached.identity;
    cache.delete(pid);
  }
  let identity;
  try {
    const raw = getAddon()?.dlp?.identity_resolver?.resolveProcess?.(pid);
    const imagePath = typeof raw?.imagePath === "string" ? raw.imagePath : "";
    identity = {
      available: raw?.available === true,
      processId: pid,
      processName: imagePath ? (0, import_node_path3.basename)(imagePath) : String(expectedProcessName || ""),
      imagePath: imagePath || void 0,
      sessionId: Number.isInteger(raw?.sessionId) ? Number(raw.sessionId) : void 0,
      userSid: typeof raw?.userSid === "string" && raw.userSid ? raw.userSid : void 0,
      userName: typeof raw?.userSid === "string" ? resolveSidName(raw.userSid) : void 0,
      groupSids: Array.isArray(raw?.groupSids) ? raw.groupSids.map(String).filter(Boolean) : [],
      groupNames: Array.isArray(raw?.groupSids) ? raw.groupSids.map(String).filter(Boolean).slice(0, 64).map(resolveSidName).filter((value) => !!value) : [],
      integrityLevel: typeof raw?.integrityLevel === "string" ? raw.integrityLevel : void 0,
      signatureTrusted: typeof raw?.signatureTrusted === "boolean" ? raw.signatureTrusted : void 0,
      publisher: typeof raw?.publisher === "string" && raw.publisher ? raw.publisher : void 0,
      sha256: typeof raw?.sha256 === "string" && /^[a-f0-9]{64}$/i.test(raw.sha256) ? raw.sha256.toLowerCase() : void 0,
      stage: typeof raw?.stage === "string" ? raw.stage : void 0,
      errorCode: Number.isInteger(raw?.errorCode) ? Number(raw.errorCode) : void 0
    };
  } catch (error) {
    identity = {
      available: false,
      processId: pid,
      processName: String(expectedProcessName || ""),
      groupSids: [],
      groupNames: [],
      stage: "native-resolver",
      errorCode: Number(error?.code) || void 0
    };
  }
  cache.set(pid, {
    identity,
    expiresAt: Date.now() + (identity.available ? CACHE_TTL_MS : unavailableCacheTtlMs)
  });
  return identity;
}

// main/modules/local_proxy.ts
var ROOT_CA_SUBJECT = "CN=PersonalSafer Local Root CA V2";
var LEGACY_ROOT_CA_SUBJECT = "CN=PersonalSafer Local Root CA";
var MAX_CAPTURE_BYTES = 8 * 1024 * 1024;
var MAX_DECODED_INSPECTION_BYTES = 16 * 1024 * 1024;
var certificatePassword = null;
var rootCertificateCheckedAt = 0;
var certificateDirectorySecured = false;
var firefoxEnterpriseRootsPrevious = null;
var state = {
  running: false,
  config: {
    enabled: false,
    installSystemProxy: false,
    mitmEnabled: true,
    host: "127.0.0.1",
    port: 8899
  },
  frontServer: null,
  httpServer: null,
  httpsServer: null,
  httpsParserServer: null,
  policy: {},
  certDir: "",
  leafCache: /* @__PURE__ */ new Map(),
  connections: /* @__PURE__ */ new Set(),
  http2Sessions: /* @__PURE__ */ new Map()
};
function getCertDir() {
  if (!state.certDir) {
    state.certDir = (0, import_node_path5.join)(import_electron5.app.getPath("userData"), "mitm-v2");
  }
  (0, import_node_fs3.mkdirSync)(state.certDir, { recursive: true });
  secureCertificateDirectory(state.certDir);
  return state.certDir;
}
function secureCertificateDirectory(directory) {
  if (certificateDirectorySecured) return;
  const identity = resolveProcessIdentity(process.pid);
  if (!identity.userSid) throw new Error("MITM_CERTIFICATE_DIRECTORY_IDENTITY_UNAVAILABLE");
  const icacls = (0, import_node_path5.join)(process.env.SystemRoot || "C:\\Windows", "System32", "icacls.exe");
  (0, import_node_child_process.execFileSync)(icacls, [
    directory,
    "/inheritance:r",
    "/grant:r",
    `*${identity.userSid}:(OI)(CI)F`,
    "*S-1-5-18:(OI)(CI)F",
    "/T",
    "/C",
    "/Q"
  ], { stdio: "ignore", windowsHide: true });
  certificateDirectorySecured = true;
}
function psQuote(value) {
  return `'${value.replace(/'/g, "''")}'`;
}
function runPowerShell(script) {
  (0, import_node_child_process.execFileSync)(
    "powershell.exe",
    ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
    { stdio: "ignore" }
  );
}
function runPowerShellOutput(script) {
  return (0, import_node_child_process.execFileSync)(
    "powershell.exe",
    ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
    { encoding: "utf8", windowsHide: true }
  ).trim();
}
function systemProxyBackupPath() {
  return (0, import_node_path5.join)(import_electron5.app.getPath("userData"), "system-proxy-backup.json");
}
function saveSystemProxyBackup() {
  const backupPath = systemProxyBackupPath();
  if ((0, import_node_fs3.existsSync)(backupPath)) return;
  const output = runPowerShellOutput(`
$settings = Get-ItemProperty -LiteralPath 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
@{
  proxyEnable = if ($null -eq $settings.ProxyEnable) { 0 } else { [int]$settings.ProxyEnable }
  proxyServer = if ($null -eq $settings.ProxyServer) { $null } else { [string]$settings.ProxyServer }
} | ConvertTo-Json -Compress
`);
  const backup = JSON.parse(output);
  (0, import_node_fs3.writeFileSync)(backupPath, JSON.stringify(backup), { encoding: "utf8", mode: 384 });
}
function restoreSystemProxyBackup() {
  const backupPath = systemProxyBackupPath();
  if (!(0, import_node_fs3.existsSync)(backupPath)) return;
  const backup = JSON.parse((0, import_node_fs3.readFileSync)(backupPath, "utf8"));
  (0, import_node_child_process.execFileSync)("reg", [
    "add",
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
    "/v",
    "ProxyEnable",
    "/t",
    "REG_DWORD",
    "/d",
    String(backup.proxyEnable ? 1 : 0),
    "/f"
  ], { stdio: "ignore" });
  if (backup.proxyServer) {
    (0, import_node_child_process.execFileSync)("reg", [
      "add",
      "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
      "/v",
      "ProxyServer",
      "/t",
      "REG_SZ",
      "/d",
      backup.proxyServer,
      "/f"
    ], { stdio: "ignore" });
  } else {
    try {
      (0, import_node_child_process.execFileSync)("reg", [
        "delete",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
        "/v",
        "ProxyServer",
        "/f"
      ], { stdio: "ignore" });
    } catch {
    }
  }
  (0, import_node_fs3.unlinkSync)(backupPath);
}
function getRootCerPath() {
  return (0, import_node_path5.join)(getCertDir(), "root.cer");
}
function certificateLifecyclePath() {
  return (0, import_node_path5.join)(getCertDir(), "lifecycle.json");
}
var FIREFOX_CERTIFICATE_POLICY_KEY = "HKCU\\Software\\Policies\\Mozilla\\Firefox\\Certificates";
function queryFirefoxEnterpriseRoots() {
  try {
    const output = (0, import_node_child_process.execFileSync)("reg.exe", ["query", FIREFOX_CERTIFICATE_POLICY_KEY, "/v", "ImportEnterpriseRoots"], {
      encoding: "utf8",
      windowsHide: true
    });
    const match = /ImportEnterpriseRoots\s+REG_DWORD\s+(0x[0-9a-f]+|\d+)/i.exec(output);
    return { exists: !!match, value: match ? Number.parseInt(match[1], 0) : 0 };
  } catch {
    return { exists: false, value: 0 };
  }
}
function enableFirefoxEnterpriseRoots() {
  if (!firefoxEnterpriseRootsPrevious) firefoxEnterpriseRootsPrevious = queryFirefoxEnterpriseRoots();
  (0, import_node_child_process.execFileSync)("reg.exe", ["add", FIREFOX_CERTIFICATE_POLICY_KEY, "/v", "ImportEnterpriseRoots", "/t", "REG_DWORD", "/d", "1", "/f"], {
    stdio: "ignore",
    windowsHide: true
  });
}
function restoreFirefoxEnterpriseRoots(previous) {
  if (previous?.exists) {
    (0, import_node_child_process.execFileSync)("reg.exe", ["add", FIREFOX_CERTIFICATE_POLICY_KEY, "/v", "ImportEnterpriseRoots", "/t", "REG_DWORD", "/d", String(previous.value), "/f"], { stdio: "ignore", windowsHide: true });
  } else {
    try {
      (0, import_node_child_process.execFileSync)("reg.exe", ["delete", FIREFOX_CERTIFICATE_POLICY_KEY, "/v", "ImportEnterpriseRoots", "/f"], { stdio: "ignore", windowsHide: true });
    } catch {
    }
  }
}
function queryRootCertificateStatus() {
  const output = runPowerShellOutput(`
$subject = ${psQuote(ROOT_CA_SUBJECT)}
$cert = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Subject -eq $subject } | Sort-Object NotAfter -Descending | Select-Object -First 1
if ($cert) {
  [pscustomobject]@{
    exists = $true
    thumbprint = $cert.Thumbprint
    notBefore = $cert.NotBefore.ToUniversalTime().ToString('o')
    notAfter = $cert.NotAfter.ToUniversalTime().ToString('o')
    hasPrivateKey = [bool]$cert.HasPrivateKey
    trustedRoot = [bool](Get-ChildItem Cert:\\CurrentUser\\Root | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })
    trustedPublisher = [bool](Get-ChildItem Cert:\\CurrentUser\\TrustedPublisher | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })
  } | ConvertTo-Json -Compress
} else {
  [pscustomobject]@{ exists = $false } | ConvertTo-Json -Compress
}
`);
  return JSON.parse(output);
}
function writeCertificateLifecycle(event, status, additionalPreviousThumbprints = []) {
  let previous = null;
  try {
    previous = JSON.parse((0, import_node_fs3.readFileSync)(certificateLifecyclePath(), "utf8"));
  } catch {
  }
  const rootCerPath = getRootCerPath();
  const rootCerSha256 = (0, import_node_fs3.existsSync)(rootCerPath) ? (0, import_node_crypto.createHash)("sha256").update((0, import_node_fs3.readFileSync)(rootCerPath)).digest("hex") : null;
  (0, import_node_fs3.writeFileSync)(certificateLifecyclePath(), JSON.stringify({
    version: 1,
    subject: ROOT_CA_SUBJECT,
    event,
    updatedAt: (/* @__PURE__ */ new Date()).toISOString(),
    createdAt: previous?.createdAt || (/* @__PURE__ */ new Date()).toISOString(),
    previousThumbprints: Array.from(/* @__PURE__ */ new Set([
      ...Array.isArray(previous?.previousThumbprints) ? previous.previousThumbprints : [],
      ...previous?.thumbprint && previous.thumbprint !== status.thumbprint ? [previous.thumbprint] : [],
      ...additionalPreviousThumbprints.filter((thumbprint) => thumbprint && thumbprint !== status.thumbprint)
    ])),
    ...status,
    rootCerSha256,
    privateKeyProtection: "Windows CurrentUser certificate store; non-exportable root key",
    firefoxEnterpriseRootsPrevious: previous?.firefoxEnterpriseRootsPrevious || firefoxEnterpriseRootsPrevious
  }, null, 2), { encoding: "utf8", mode: 384 });
}
function removeRootCertificateFromStores() {
  runPowerShell(`
$subject = ${psQuote(ROOT_CA_SUBJECT)}
$legacySubject = ${psQuote(LEGACY_ROOT_CA_SUBJECT)}
$my = Get-ChildItem Cert:\\CurrentUser\\My
$my | Where-Object { $_.Issuer -eq $subject -or $_.Subject -eq $subject -or $_.Subject -eq $legacySubject } | Remove-Item -Force
@('Cert:\\CurrentUser\\Root','Cert:\\CurrentUser\\TrustedPublisher') | ForEach-Object {
  Get-ChildItem $_ | Where-Object { $_.Subject -eq $subject -or $_.Subject -eq $legacySubject } | Remove-Item -Force
}
`);
}
function getCertificatePasswordPath() {
  return (0, import_node_path5.join)(getCertDir(), "pfx-password.dpapi");
}
function getCertificatePassword() {
  if (certificatePassword) return certificatePassword;
  if (!import_electron5.safeStorage.isEncryptionAvailable()) {
    throw new Error("Windows credential protection is unavailable; refusing to create MITM keys");
  }
  const passwordPath = getCertificatePasswordPath();
  if ((0, import_node_fs3.existsSync)(passwordPath)) {
    certificatePassword = import_electron5.safeStorage.decryptString((0, import_node_fs3.readFileSync)(passwordPath));
  } else {
    certificatePassword = (0, import_node_crypto.randomBytes)(32).toString("base64url");
    (0, import_node_fs3.writeFileSync)(passwordPath, import_electron5.safeStorage.encryptString(certificatePassword), { mode: 384 });
  }
  return certificatePassword;
}
function getLeafPfxPath(hostname) {
  return (0, import_node_path5.join)(getCertDir(), `${hostname.replace(/[^a-zA-Z0-9.-]/g, "_")}.pfx`);
}
function ensureRootCertificate() {
  if (Date.now() - rootCertificateCheckedAt < 10 * 6e4 && (0, import_node_fs3.existsSync)(getRootCerPath())) return;
  const rootCerPath = getRootCerPath();
  const legacyPfxPath = (0, import_node_path5.join)(import_electron5.app.getPath("userData"), "mitm", "root.pfx");
  if ((0, import_node_fs3.existsSync)(legacyPfxPath)) (0, import_node_fs3.unlinkSync)(legacyPfxPath);
  const script = `
$legacySubject = ${psQuote(LEGACY_ROOT_CA_SUBJECT)}
@('Cert:\\CurrentUser\\Root','Cert:\\CurrentUser\\TrustedPublisher','Cert:\\CurrentUser\\My') | ForEach-Object {
  Get-ChildItem $_ | Where-Object { $_.Subject -eq $legacySubject } | Remove-Item -Force
}
$subject = ${psQuote(ROOT_CA_SUBJECT)}
$rootCer = ${psQuote(rootCerPath)}
$cert = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Subject -eq $subject } | Sort-Object NotAfter -Descending | Select-Object -First 1
if ($cert -and $cert.NotAfter -lt (Get-Date).AddDays(90)) {
  @('Cert:\\CurrentUser\\Root','Cert:\\CurrentUser\\TrustedPublisher') | ForEach-Object { Get-ChildItem $_ | Where-Object { $_.Thumbprint -eq $cert.Thumbprint } | Remove-Item -Force }
  $cert | Remove-Item -Force
  $cert = $null
}
if (-not $cert) {
  $cert = New-SelfSignedCertificate -Type Custom -Subject $subject -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -KeyUsage CertSign, CRLSign, DigitalSignature -TextExtension @('2.5.29.19={critical}{text}CA=true') -CertStoreLocation 'Cert:\\CurrentUser\\My' -NotAfter (Get-Date).AddYears(5)
}
Export-Certificate -Cert $cert -FilePath $rootCer -Force | Out-Null
`;
  runPowerShell(script);
  try {
    (0, import_node_child_process.execFileSync)("certutil", ["-user", "-addstore", "-f", "Root", rootCerPath], { stdio: "ignore" });
  } catch {
  }
  try {
    (0, import_node_child_process.execFileSync)("certutil", ["-user", "-addstore", "-f", "TrustedPublisher", rootCerPath], { stdio: "ignore" });
  } catch {
  }
  rootCertificateCheckedAt = Date.now();
  enableFirefoxEnterpriseRoots();
  writeCertificateLifecycle("ensure", queryRootCertificateStatus());
}
function ensureLeafCertificate(hostname) {
  const normalizedHost = hostname.toLowerCase();
  const leafPfxPath = getLeafPfxPath(normalizedHost);
  const password = getCertificatePassword();
  ensureRootCertificate();
  const script = `
$hostName = ${psQuote(normalizedHost)}
$subject = ${psQuote(ROOT_CA_SUBJECT)}
$leafPfx = ${psQuote(leafPfxPath)}
$pwd = ConvertTo-SecureString ${psQuote(password)} -AsPlainText -Force
$root = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Subject -eq $subject } | Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $root) { throw 'Root CA missing' }
$leafSubject = 'CN=' + $hostName
$leaf = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Subject -eq $leafSubject -and $_.Issuer -eq $root.Subject } | Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $leaf) {
  $leaf = New-SelfSignedCertificate -Type Custom -DnsName $hostName -Subject $leafSubject -Signer $root -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyExportPolicy Exportable -TextExtension @('2.5.29.19={critical}{text}CA=false','2.5.29.37={text}1.3.6.1.5.5.7.3.1') -CertStoreLocation 'Cert:\\CurrentUser\\My' -NotAfter (Get-Date).AddYears(2)
}
Export-PfxCertificate -Cert $leaf -FilePath $leafPfx -Password $pwd -Force | Out-Null
`;
  runPowerShell(script);
  return leafPfxPath;
}
function getSecureContext(hostname) {
  const normalizedHost = hostname.toLowerCase();
  const cached = state.leafCache.get(normalizedHost);
  if (cached) {
    return cached;
  }
  const pfxPath = ensureLeafCertificate(normalizedHost);
  const context = tls.createSecureContext({
    pfx: (0, import_node_fs3.readFileSync)(pfxPath),
    passphrase: getCertificatePassword()
  });
  state.leafCache.set(normalizedHost, context);
  return context;
}
function containsNoCase(haystack, needle) {
  return haystack.toLowerCase().includes(needle.toLowerCase());
}
function domainMatches(host, rule) {
  const normalizedHost = host.toLowerCase();
  const normalizedRule = rule.toLowerCase();
  return normalizedHost === normalizedRule || normalizedHost.endsWith(`.${normalizedRule}`);
}
function toHeaderStrings(headers) {
  const values2 = [];
  for (const [key, value] of Object.entries(headers)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        values2.push(`${key}: ${item}`);
      }
    } else if (typeof value === "string") {
      values2.push(`${key}: ${value}`);
    }
  }
  return values2;
}
function isInspectableContentType(contentType) {
  const lowered = contentType.toLowerCase();
  return lowered.startsWith("text/") || lowered.startsWith("application/json");
}
function decodeBodyPreview(body, contentEncoding) {
  const encoding = contentEncoding.toLowerCase();
  if (encoding === "gzip") {
    return (0, import_node_zlib.gunzipSync)(body, { maxOutputLength: MAX_DECODED_INSPECTION_BYTES }).toString("utf8");
  }
  if (encoding === "deflate") {
    return (0, import_node_zlib.inflateSync)(body, { maxOutputLength: MAX_DECODED_INSPECTION_BYTES }).toString("utf8");
  }
  return body.toString("utf8");
}
function collectJsonSemantics(input, basePath, out) {
  if (Array.isArray(input)) {
    input.forEach((item, index) => collectJsonSemantics(item, `${basePath}[${index}]`, out));
    return;
  }
  if (input && typeof input === "object") {
    for (const [key, value] of Object.entries(input)) {
      const nextPath = basePath ? `${basePath}.${key}` : key;
      out.keys.push(key);
      out.paths.push(nextPath);
      collectJsonSemantics(value, nextPath, out);
    }
    return;
  }
  if (input !== void 0 && input !== null) {
    const value = String(input);
    out.values.push(value);
    out.entries.push({
      key: basePath.includes(".") ? basePath.slice(basePath.lastIndexOf(".") + 1) : basePath,
      path: basePath,
      value
    });
  }
}
function normalizeJsonPathRule(rule) {
  return rule.replace(/\[\]/g, "[*]");
}
function globMatchNoCase(text, pattern) {
  let textIndex = 0;
  let patternIndex = 0;
  let starPattern = -1;
  let starText = -1;
  const foldedText = text.toLowerCase();
  const foldedPattern = normalizeJsonPathRule(pattern).toLowerCase();
  while (textIndex < foldedText.length) {
    if (patternIndex < foldedPattern.length && foldedPattern[patternIndex] === "*") {
      starPattern = ++patternIndex;
      starText = textIndex;
      continue;
    }
    if (patternIndex < foldedPattern.length && foldedPattern[patternIndex] === foldedText[textIndex]) {
      patternIndex++;
      textIndex++;
      continue;
    }
    if (starPattern !== -1) {
      patternIndex = starPattern;
      textIndex = ++starText;
      continue;
    }
    return false;
  }
  while (patternIndex < foldedPattern.length && foldedPattern[patternIndex] === "*") {
    patternIndex++;
  }
  return patternIndex === foldedPattern.length;
}
function jsonPathRuleMatches(path, rule) {
  if (!rule) {
    return false;
  }
  return globMatchNoCase(path, rule) || containsNoCase(path, rule);
}
function parseJsonPredicateRule(rule) {
  const leftBrace = rule.indexOf("{");
  const rightBrace = leftBrace >= 0 ? rule.indexOf("}", leftBrace + 1) : -1;
  if (leftBrace < 0 || rightBrace <= leftBrace + 1) {
    return null;
  }
  const predicate = rule.slice(leftBrace + 1, rightBrace);
  const prefixPattern = rule.slice(0, leftBrace);
  const suffix = rule.slice(rightBrace + 1);
  const groupParts = predicate.split("||").map((item) => item.trim()).filter(Boolean);
  const groups = [];
  for (const groupPart of groupParts) {
    const parts = groupPart.split(/&&|,/).map((item) => item.trim()).filter(Boolean);
    const conditions = [];
    for (const part of parts) {
      const operators = [
        { token: "!=", operator: "ne" },
        { token: ">=", operator: "ge" },
        { token: "<=", operator: "le" },
        { token: ">", operator: "gt" },
        { token: "<", operator: "lt" },
        { token: "=", operator: "eq" }
      ];
      let resolvedOperator = null;
      let splitIndex = -1;
      let separatorLength = 0;
      for (const candidate of operators) {
        const index = part.indexOf(candidate.token);
        if (index > 0) {
          resolvedOperator = candidate.operator;
          splitIndex = index;
          separatorLength = candidate.token.length;
          break;
        }
      }
      if (!resolvedOperator) {
        return null;
      }
      if (splitIndex <= 0 || splitIndex >= part.length - separatorLength) {
        return null;
      }
      const key = part.slice(0, splitIndex).trim();
      const valuePattern = part.slice(splitIndex + separatorLength).trim();
      if (!key || !valuePattern) {
        return null;
      }
      conditions.push({ key, valuePattern, operator: resolvedOperator });
    }
    if (conditions.length === 0) {
      return null;
    }
    groups.push(conditions);
  }
  if (groups.length === 0 || !suffix) {
    return null;
  }
  return {
    prefixPattern,
    groups,
    suffix
  };
}
function endsWithNoCase(text, suffix) {
  return text.toLowerCase().endsWith(suffix.toLowerCase());
}
function equalsNoCase(left, right) {
  return left.toLowerCase() === right.toLowerCase();
}
function valuePatternMatches(value, pattern) {
  return globMatchNoCase(value, pattern) || containsNoCase(value, pattern);
}
function parseNumericValue(value) {
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  if (!/^-?\d+(\.\d+)?$/.test(trimmed)) {
    return null;
  }
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : null;
}
function predicateConditionMatches(candidateValue, condition) {
  if (condition.operator === "eq") {
    return valuePatternMatches(candidateValue, condition.valuePattern);
  }
  if (condition.operator === "ne") {
    return !valuePatternMatches(candidateValue, condition.valuePattern);
  }
  const left = parseNumericValue(candidateValue);
  const right = parseNumericValue(condition.valuePattern);
  if (left === null || right === null) {
    return false;
  }
  if (condition.operator === "gt") return left > right;
  if (condition.operator === "ge") return left >= right;
  if (condition.operator === "lt") return left < right;
  return left <= right;
}
function jsonPredicateRuleMatches(semantic, rule) {
  const parsed = parseJsonPredicateRule(rule);
  if (!parsed) {
    return false;
  }
  for (const entry of semantic.entries) {
    if (!endsWithNoCase(entry.path, parsed.suffix)) {
      continue;
    }
    const objectPath = entry.path.slice(0, entry.path.length - parsed.suffix.length);
    if (!jsonPathRuleMatches(objectPath, parsed.prefixPattern)) {
      continue;
    }
    if (parsed.groups.some((conditions) => conditions.every((condition) => {
      const siblingPath = objectPath ? `${objectPath}.${condition.key}` : condition.key;
      const candidateMatched = semantic.entries.some(
        (candidate) => equalsNoCase(candidate.path, siblingPath) && predicateConditionMatches(candidate.value, condition)
      );
      return candidateMatched;
    }))) {
      return true;
    }
  }
  return false;
}
function inspectTextualBody(bodyText, contentType) {
  const semantic = { keys: [], paths: [], values: [], entries: [] };
  if (contentType.toLowerCase().startsWith("application/json")) {
    try {
      collectJsonSemantics(JSON.parse(bodyText), "", semantic);
    } catch {
    }
  }
  return semantic;
}
function evaluateProxyPolicy(targetUrl, headers, bodyText, contentType, headerRules, bodyRules, jsonKeyRules, jsonPathRules, jsonValueRules) {
  const policy = state.policy;
  const headerLines = toHeaderStrings(headers);
  for (const domainRule of policy.blockedDomains || []) {
    if (domainMatches(targetUrl.hostname, domainRule)) {
      return { blocked: true, reason: `domain:${domainRule}` };
    }
  }
  for (const urlRule of policy.blockedUrls || []) {
    if (containsNoCase(targetUrl.toString(), urlRule)) {
      return { blocked: true, reason: `url:${urlRule}` };
    }
  }
  for (const headerRule of headerRules) {
    if (headerLines.some((line) => containsNoCase(line, headerRule))) {
      return { blocked: true, reason: `header:${headerRule}` };
    }
  }
  if (bodyText) {
    for (const bodyRule of bodyRules) {
      if (containsNoCase(bodyText, bodyRule)) {
        return { blocked: true, reason: `body:${bodyRule}` };
      }
    }
    const semantic = inspectTextualBody(bodyText, contentType);
    for (const keyRule of jsonKeyRules) {
      if (semantic.keys.some((value) => containsNoCase(value, keyRule))) {
        return { blocked: true, reason: `json-key:${keyRule}` };
      }
    }
    for (const pathRule of jsonPathRules) {
      if (semantic.paths.some((value) => jsonPathRuleMatches(value, pathRule)) || jsonPredicateRuleMatches(semantic, pathRule)) {
        return { blocked: true, reason: `json-path:${pathRule}` };
      }
    }
    for (const valueRule of jsonValueRules) {
      if (semantic.values.some((value) => containsNoCase(value, valueRule))) {
        return { blocked: true, reason: `json-value:${valueRule}` };
      }
    }
  }
  return { blocked: false };
}
function applyUnifiedNetworkPolicy(decision, processInfo, direction) {
  const matrix = evaluateUnifiedPolicy(state.policy.unifiedRules, {
    channel: "network",
    direction,
    identity: processInfo.identity,
    processName: processInfo.processName
  }, decision.blocked ? "block" : "allow");
  if (!matrix.ruleId) return decision;
  return {
    blocked: matrix.action === "block" || matrix.action === "quarantine",
    reason: matrix.explanation
  };
}
function requiresHttpsMitm() {
  const policy = state.policy;
  return [
    policy.blockedUrls,
    policy.blockedHttpHeaders,
    policy.blockedHttpTrailers,
    policy.blockedHttpBodyPatterns,
    policy.blockedJsonKeys,
    policy.blockedJsonPaths,
    policy.blockedJsonValues
  ].some((rules) => Array.isArray(rules) && rules.length > 0);
}
function shouldBypassHttpsInspection(host, processInfo) {
  const config = state.policy.httpsInspection;
  if (config?.compatibilityMode !== "explicit-bypass") return false;
  const domainBypass = (config.bypassDomains || []).some((rule) => domainMatches(host, rule));
  const processName = processInfo.processName.toLowerCase();
  const processBypass = (config.bypassProcessNames || []).some((name) => name.toLowerCase() === processName);
  return domainBypass || processBypass;
}
async function readBody(stream, maxBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of stream) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buffer.length;
    if (total > maxBytes) {
      throw new Error(`payload too large: ${total}`);
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks);
}
function normalizeAddress(address) {
  if (!address) return "";
  if (address.startsWith("::ffff:")) {
    return address.slice(7);
  }
  return address;
}
function getAddressFamily(address) {
  return address.includes(":") ? 23 : 2;
}
function lookupSocketProcess(socket) {
  const cached = socket.__psProcessInfo;
  if (cached) {
    return cached;
  }
  const fallbackIdentity = resolveProcessIdentity(0, "unknown");
  const fallback = {
    pid: 0,
    processName: "unknown",
    identity: fallbackIdentity,
    mapped: false
  };
  const addon = getAddon();
  if (!addon || !isAddonLoaded() || !addon.dlp?.kernel_comm?.lookupConnectionProcess) {
    return fallback;
  }
  const remoteAddress = normalizeAddress(socket.remoteAddress);
  const localAddress = normalizeAddress(socket.localAddress);
  const remotePort = socket.remotePort || 0;
  const localPort = socket.localPort || 0;
  if (!remoteAddress || !localAddress || !remotePort || !localPort) {
    return fallback;
  }
  const mapped = addon.dlp.kernel_comm.lookupConnectionProcess({
    localAddress: remoteAddress,
    localPort: remotePort,
    remoteAddress: localAddress,
    remotePort: localPort
  });
  const mappedPid = Number(mapped?.pid || 0);
  if (!mappedPid) return fallback;
  const result = {
    pid: mappedPid,
    processName: String(mapped?.processName || "unknown"),
    identity: resolveProcessIdentity(
      mappedPid,
      String(mapped?.processName || "unknown")
    ),
    mapped: true
  };
  socket.__psProcessInfo = result;
  return result;
}
function queryTransparentOriginalDestination(socket, processInfo) {
  const cached = socket.__psOriginalDestination;
  if (cached) {
    return cached;
  }
  const addon = getAddon();
  if (!addon || !isAddonLoaded() || !addon.dlp?.kernel_comm?.queryRedirectDestination) {
    return null;
  }
  const localAddress = normalizeAddress(socket.remoteAddress || "127.0.0.1");
  const localPort = socket.remotePort || 0;
  if (!localAddress || !localPort || !processInfo.pid) {
    return null;
  }
  const query = addon.dlp.kernel_comm.queryRedirectDestination({
    processId: processInfo.pid,
    protocol: 6,
    addressFamily: getAddressFamily(localAddress),
    localPort,
    localAddress
  });
  if (!query?.found) {
    console.log(`[netproxy] no redirect mapping pid=${processInfo.pid} local=${localAddress}:${localPort}`);
    return null;
  }
  const destination = {
    address: String(query.originalRemoteAddress || ""),
    port: Number(query.originalRemotePort || 0)
  };
  console.log(`[netproxy] redirect mapping pid=${processInfo.pid} local=${localAddress}:${localPort} -> ${destination.address}:${destination.port}`);
  socket.__psOriginalDestination = destination;
  return destination;
}
function buildTargetUrl(req, forcedScheme) {
  const authority = String(
    req.headers.host || req.headers[":authority"] || req.socket.__psTargetHost || ""
  );
  const originalDestination = req.socket.__psOriginalDestination;
  if (forcedScheme) {
    const host = authority || (originalDestination ? `${originalDestination.address}:${originalDestination.port}` : "");
    return new URL(`${forcedScheme}://${host}${req.url || "/"}`);
  }
  if (req.url && /^https?:\/\//i.test(req.url)) {
    return new URL(req.url);
  }
  return new URL(`http://${authority || (originalDestination ? `${originalDestination.address}:${originalDestination.port}` : "")}${req.url || "/"}`);
}
function filterUpstreamHeaders(headers, protocol) {
  const output = {};
  for (const [key, value] of Object.entries(headers)) {
    const lowered = key.toLowerCase();
    if (lowered === "proxy-connection" || lowered === "connection" || lowered === "keep-alive" || lowered === "transfer-encoding" || lowered === "upgrade") {
      continue;
    }
    if (protocol === "http2" && lowered.startsWith(":")) {
      continue;
    }
    if (value !== void 0) {
      output[key] = value;
    }
  }
  return output;
}
function filterDownstreamHeaders(headers) {
  const output = {};
  for (const [key, value] of Object.entries(headers)) {
    const lowered = key.toLowerCase();
    if (lowered.startsWith(":") || lowered === "transfer-encoding" || lowered === "connection") {
      continue;
    }
    output[key] = value;
  }
  return output;
}
function respondBlocked(res, reason) {
  res.writeHead(403, { "content-type": "text/plain; charset=utf-8" });
  res.end(`Blocked by PersonalSafer local proxy: ${reason}`);
}
function recordProxyAudit(type, action, url, processInfo, remotePort, details) {
  recordExternalNetEvent({
    type,
    action,
    processName: processInfo.processName || "local_proxy",
    processId: processInfo.pid,
    url,
    details: details || url,
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    timestampMs: Date.now(),
    remotePort,
    localPort: state.config.port,
    protocol: 6
  });
}
function recordWebSocketAudit(action, url, processInfo, remotePort, details) {
  recordExternalNetEvent({
    type: "websocket_message",
    action,
    processName: processInfo.processName || "local_proxy",
    processId: processInfo.pid,
    url,
    details: details || url,
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    timestampMs: Date.now(),
    remotePort,
    localPort: state.config.port,
    protocol: 6
  });
}
async function proxyViaHttp1(targetUrl, req, requestBody) {
  const transport = targetUrl.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const upstreamReq = transport.request(
      {
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname,
        port: targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "https:" ? 443 : 80,
        method: req.method,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        headers: {
          ...filterUpstreamHeaders(req.headers, "http1"),
          host: targetUrl.host,
          "content-length": String(requestBody.length)
        },
        rejectUnauthorized: true,
        servername: targetUrl.hostname
      },
      (upstreamRes) => {
        const trailers = {};
        upstreamRes.once("end", () => Object.assign(
          trailers,
          filterDownstreamHeaders(upstreamRes.trailers)
        ));
        resolve({
          statusCode: upstreamRes.statusCode || 200,
          headers: filterDownstreamHeaders(upstreamRes.headers),
          trailers,
          bodyStream: upstreamRes,
          destroy: () => upstreamRes.destroy()
        });
      }
    );
    upstreamReq.on("error", reject);
    if (requestBody.length > 0) {
      upstreamReq.write(requestBody);
    }
    upstreamReq.end();
  });
}
async function proxyViaHttp2(targetUrl, req, requestBody) {
  const origin = `${targetUrl.protocol}//${targetUrl.host}`;
  return new Promise((resolve, reject) => {
    let session = state.http2Sessions.get(origin);
    if (!session || session.closed || session.destroyed) {
      session = http2.connect(origin, {
        rejectUnauthorized: true,
        servername: targetUrl.hostname
      });
      state.http2Sessions.set(origin, session);
      const ownedSession = session;
      session.once("close", () => {
        if (state.http2Sessions.get(origin) === ownedSession) state.http2Sessions.delete(origin);
      });
      session.on("error", () => {
        if (!ownedSession.destroyed) ownedSession.destroy();
      });
    }
    const headers = {
      ":method": req.method || "GET",
      ":path": `${targetUrl.pathname}${targetUrl.search}`,
      ":scheme": targetUrl.protocol.replace(":", ""),
      ":authority": targetUrl.host,
      ...filterUpstreamHeaders(req.headers, "http2")
    };
    const trailers = {};
    let settled = false;
    const failBeforeHeaders = (error) => {
      if (!settled) reject(error);
    };
    const stream = session.request(headers);
    stream.on("response", (headersMap) => {
      let statusCode = 200;
      const normalized = {};
      for (const [key, value] of Object.entries(headersMap)) {
        if (key === ":status") {
          statusCode = Number(value || 200);
        } else if (typeof value === "string" || Array.isArray(value)) {
          normalized[key] = value;
        }
      }
      settled = true;
      resolve({
        statusCode,
        headers: filterDownstreamHeaders(normalized),
        trailers,
        bodyStream: stream,
        destroy: () => stream.destroy()
      });
    });
    stream.on("trailers", (headersMap) => {
      for (const [key, value] of Object.entries(headersMap)) {
        if (typeof value === "string" || Array.isArray(value)) {
          trailers[key] = value;
        }
      }
    });
    stream.on("error", failBeforeHeaders);
    if (requestBody.length > 0) {
      stream.write(requestBody);
    }
    stream.end();
  });
}
async function proxyUpstream(targetUrl, req, requestBody) {
  if (targetUrl.protocol === "https:") {
    try {
      return await proxyViaHttp2(targetUrl, req, requestBody);
    } catch {
      return proxyViaHttp1(targetUrl, req, requestBody);
    }
  }
  return proxyViaHttp1(targetUrl, req, requestBody);
}
function hasResponseBodyRules() {
  return [
    state.policy.blockedHttpBodyPatterns,
    state.policy.blockedJsonKeys,
    state.policy.blockedJsonPaths,
    state.policy.blockedJsonValues
  ].some((rules) => Array.isArray(rules) && rules.length > 0);
}
async function streamDownstreamBody(res, bodyStream) {
  if (!res.write) {
    res.end(await readBody(bodyStream, MAX_CAPTURE_BYTES));
    return;
  }
  for await (const chunk of bodyStream) {
    if (!res.write(chunk) && res.once) await (0, import_node_events.once)(res, "drain");
  }
  res.end();
}
async function handleProxyRequest(req, res, forcedScheme) {
  let targetUrl;
  let requestBody = Buffer.alloc(0);
  try {
    targetUrl = buildTargetUrl(req, forcedScheme);
    requestBody = await readBody(req, MAX_CAPTURE_BYTES);
    console.log(`[netproxy] request ${req.method || "GET"} ${targetUrl.toString()} transparent=${req.socket.__psTransparent ? "yes" : "no"}`);
  } catch (error) {
    res.writeHead(400, { "content-type": "text/plain; charset=utf-8" });
    res.end(error?.message || "invalid proxy request");
    return;
  }
  const processInfo = lookupSocketProcess(req.socket);
  const requestContentType = String(req.headers["content-type"] || "");
  const requestText = requestBody.length > 0 && isInspectableContentType(requestContentType) ? requestBody.toString("utf8") : "";
  const requestDecision = applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    req.headers,
    requestText,
    requestContentType,
    state.policy.blockedHttpHeaders || [],
    state.policy.blockedHttpBodyPatterns || [],
    state.policy.blockedJsonKeys || [],
    state.policy.blockedJsonPaths || [],
    state.policy.blockedJsonValues || []
  ), processInfo, "outbound");
  recordProxyAudit(
    "http_request",
    requestDecision.blocked ? "blocked" : "logged",
    targetUrl.toString(),
    processInfo,
    targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "https:" ? 443 : 80,
    requestDecision.reason
  );
  if (requestDecision.blocked) {
    respondBlocked(res, requestDecision.reason || "request-policy");
    return;
  }
  let upstream;
  try {
    upstream = await proxyUpstream(targetUrl, req, requestBody);
  } catch (error) {
    res.writeHead(502, { "content-type": "text/plain; charset=utf-8" });
    res.end(error?.message || "upstream request failed");
    return;
  }
  const responseContentType = String(upstream.headers["content-type"] || "");
  const responseEncoding = String(upstream.headers["content-encoding"] || "");
  const headerDecision = applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    upstream.headers,
    "",
    responseContentType,
    state.policy.blockedHttpHeaders || [],
    [],
    [],
    [],
    []
  ), processInfo, "inbound");
  if (headerDecision.blocked) {
    upstream.destroy();
    recordProxyAudit(
      "http_response",
      "blocked",
      targetUrl.toString(),
      processInfo,
      targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "https:" ? 443 : 80,
      headerDecision.reason
    );
    respondBlocked(res, headerDecision.reason || "response-header-policy");
    return;
  }
  const inspectBody = hasResponseBodyRules() && isInspectableContentType(responseContentType);
  const inspectTrailers = (state.policy.blockedHttpTrailers || []).length > 0;
  if (!inspectBody && !inspectTrailers) {
    recordProxyAudit(
      "http_response",
      "logged",
      targetUrl.toString(),
      processInfo,
      targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "https:" ? 443 : 80
    );
    res.writeHead(upstream.statusCode, upstream.headers);
    try {
      await streamDownstreamBody(res, upstream.bodyStream);
    } catch {
      upstream.destroy();
      try {
        res.end();
      } catch {
      }
    }
    return;
  }
  let responseBody;
  try {
    responseBody = await readBody(upstream.bodyStream, MAX_CAPTURE_BYTES);
  } catch {
    upstream.destroy();
    recordProxyAudit(
      "http_response",
      "blocked",
      targetUrl.toString(),
      processInfo,
      targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "https:" ? 443 : 80,
      "response-inspection-limit"
    );
    respondBlocked(res, "response-inspection-limit");
    return;
  }
  let responseText = "";
  try {
    responseText = inspectBody && responseBody.length > 0 ? decodeBodyPreview(responseBody, responseEncoding) : "";
  } catch {
    recordProxyAudit(
      "http_response",
      "blocked",
      targetUrl.toString(),
      processInfo,
      targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "https:" ? 443 : 80,
      "response-decoding-limit"
    );
    respondBlocked(res, "response-decoding-limit");
    return;
  }
  const responseDecision = applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    { ...upstream.headers, ...upstream.trailers },
    responseText,
    responseContentType,
    state.policy.blockedHttpTrailers || [],
    state.policy.blockedHttpBodyPatterns || [],
    state.policy.blockedJsonKeys || [],
    state.policy.blockedJsonPaths || [],
    state.policy.blockedJsonValues || []
  ), processInfo, "inbound");
  recordProxyAudit(
    "http_response",
    responseDecision.blocked ? "blocked" : "logged",
    targetUrl.toString(),
    processInfo,
    targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "https:" ? 443 : 80,
    responseDecision.reason
  );
  if (responseDecision.blocked) {
    respondBlocked(res, responseDecision.reason || "response-policy");
    return;
  }
  const downstreamHeaders = {
    ...upstream.headers,
    "content-length": String(responseBody.length)
  };
  res.writeHead(upstream.statusCode, downstreamHeaders);
  res.end(responseBody);
}
function buildUpgradeRequest(targetUrl, req) {
  const path = `${targetUrl.pathname}${targetUrl.search}`;
  const lines = [`${req.method || "GET"} ${path} HTTP/${req.httpVersion || "1.1"}`];
  let hasHost = false;
  const rawHeaders = req.rawHeaders || [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    const value = rawHeaders[i + 1];
    const lowered = name.toLowerCase();
    if (lowered === "proxy-connection") continue;
    if (lowered === "host") hasHost = true;
    if (lowered === "sec-websocket-extensions") {
      const extensions = value.split(",").map((item) => item.trim()).filter((item) => item && !/^permessage-deflate(?:\s*;|$)/i.test(item));
      if (extensions.length > 0) lines.push(`${name}: ${extensions.join(", ")}`);
      continue;
    }
    lines.push(`${name}: ${value}`);
  }
  if (!hasHost) {
    lines.push(`Host: ${targetUrl.host}`);
  }
  lines.push("", "");
  return Buffer.from(lines.join("\r\n"), "utf8");
}
function createCloseFrame(code, reason = "") {
  const reasonBuffer = Buffer.from(reason, "utf8");
  const payload = Buffer.alloc(2 + reasonBuffer.length);
  payload.writeUInt16BE(code, 0);
  reasonBuffer.copy(payload, 2);
  const frame = Buffer.alloc(2 + payload.length);
  frame[0] = 136;
  frame[1] = payload.length;
  payload.copy(frame, 2);
  return frame;
}
function inspectWebSocketTextMessage(text, targetUrl, processInfo, remotePort, direction) {
  const contentType = text.trim().startsWith("{") || text.trim().startsWith("[") ? "application/json" : "text/plain";
  const result = applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    {},
    text,
    contentType,
    [],
    state.policy.blockedHttpBodyPatterns || [],
    state.policy.blockedJsonKeys || [],
    state.policy.blockedJsonPaths || [],
    state.policy.blockedJsonValues || []
  ), processInfo, direction === "c2s" ? "outbound" : "inbound");
  recordWebSocketAudit(
    result.blocked ? "blocked" : "logged",
    `WS ${targetUrl.toString()}`,
    processInfo,
    remotePort,
    `${direction} ${text.slice(0, 256)}`
  );
  return result;
}
function inspectWebSocketBinaryMessage(content, targetUrl, processInfo, remotePort, direction) {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(content);
    return inspectWebSocketTextMessage(text, targetUrl, processInfo, remotePort, direction);
  } catch {
    recordWebSocketAudit(
      "logged",
      `WS ${targetUrl.toString()}`,
      processInfo,
      remotePort,
      `${direction} binary bytes=${content.length} encoding=non-utf8`
    );
    return { blocked: false };
  }
}
function parseWebSocketCompressionOptions(headerText) {
  const match = /sec-websocket-extensions:\s*([^\r\n]+)/i.exec(headerText);
  if (!match) {
    return {
      perMessageDeflate: false,
      clientNoContextTakeover: false,
      serverNoContextTakeover: false
    };
  }
  const value = match[1].toLowerCase();
  return {
    perMessageDeflate: value.includes("permessage-deflate"),
    clientNoContextTakeover: value.includes("client_no_context_takeover"),
    serverNoContextTakeover: value.includes("server_no_context_takeover")
  };
}
function inflatePerMessageDeflateMessage(payload) {
  return (0, import_node_zlib.inflateSync)(Buffer.concat([payload, Buffer.from([0, 0, 255, 255])]));
}
function attachWebSocketInspector(source, destination, targetUrl, processInfo, direction, remotePort, compression, closeBoth) {
  let pending = Buffer.alloc(0);
  let messageState = null;
  source.on("data", (chunk) => {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 2) {
      const first = pending[0];
      const second = pending[1];
      const fin = (first & 128) !== 0;
      const rsv1 = (first & 64) !== 0;
      const opcode = first & 15;
      const masked = (second & 128) !== 0;
      let payloadLength = second & 127;
      let offset = 2;
      if (payloadLength === 126) {
        if (pending.length < offset + 2) return;
        payloadLength = pending.readUInt16BE(offset);
        offset += 2;
      } else if (payloadLength === 127) {
        if (pending.length < offset + 8) return;
        const bigLength = Number(pending.readBigUInt64BE(offset));
        if (!Number.isFinite(bigLength) || bigLength > MAX_CAPTURE_BYTES) {
          closeBoth("websocket-frame-too-large");
          return;
        }
        payloadLength = bigLength;
        offset += 8;
      }
      const maskBytes = masked ? 4 : 0;
      if (pending.length < offset + maskBytes + payloadLength) return;
      const rawFrame = pending.subarray(0, offset + maskBytes + payloadLength);
      pending = pending.subarray(offset + maskBytes + payloadLength);
      let mask = null;
      if (masked) {
        mask = rawFrame.subarray(offset, offset + 4);
        offset += 4;
      }
      const payload = Buffer.from(rawFrame.subarray(offset, offset + payloadLength));
      if (mask) {
        for (let i = 0; i < payload.length; i++) {
          payload[i] ^= mask[i % 4];
        }
      }
      if (opcode === 8) {
        destination.write(rawFrame);
        try {
          destination.end();
        } catch {
        }
        try {
          source.end();
        } catch {
        }
        return;
      }
      if (opcode === 9 || opcode === 10) {
        destination.write(rawFrame);
        continue;
      }
      if (opcode === 1 || opcode === 0 && messageState?.opcode === 1) {
        if (opcode === 1) {
          messageState = { opcode: 1, compressed: rsv1, chunks: [payload], rawFrames: [Buffer.from(rawFrame)], totalBytes: payload.length };
        } else if (messageState) {
          messageState.chunks.push(payload);
          messageState.rawFrames.push(Buffer.from(rawFrame));
          messageState.totalBytes += payload.length;
        }
        if (messageState && messageState.totalBytes > MAX_CAPTURE_BYTES) {
          closeBoth("websocket-message-too-large");
          return;
        }
        if (fin && messageState) {
          let content = Buffer.concat(messageState.chunks);
          let inspectable = true;
          if (messageState.compressed && compression.perMessageDeflate) {
            const noContextTakeover = direction === "c2s" ? compression.clientNoContextTakeover : compression.serverNoContextTakeover;
            if (noContextTakeover) {
              try {
                content = inflatePerMessageDeflateMessage(content);
              } catch {
                closeBoth("websocket-permessage-deflate");
                return;
              }
            } else {
              inspectable = false;
            }
          }
          const rawFrames = messageState.rawFrames;
          messageState = null;
          if (inspectable) {
            const text = content.toString("utf8");
            const result = inspectWebSocketTextMessage(text, targetUrl, processInfo, remotePort, direction);
            if (result.blocked) {
              closeBoth(result.reason || "websocket-policy");
              return;
            }
          }
          for (const frame of rawFrames) {
            destination.write(frame);
          }
        }
      } else if (opcode === 2 || opcode === 0 && messageState?.opcode === 2) {
        if (opcode === 2) {
          messageState = { opcode: 2, compressed: rsv1, chunks: [payload], rawFrames: [Buffer.from(rawFrame)], totalBytes: payload.length };
        } else if (messageState) {
          messageState.chunks.push(payload);
          messageState.rawFrames.push(Buffer.from(rawFrame));
          messageState.totalBytes += payload.length;
        }
        if (messageState && messageState.totalBytes > MAX_CAPTURE_BYTES) {
          closeBoth("websocket-message-too-large");
          return;
        }
        if (fin) {
          if (messageState) {
            let content = Buffer.concat(messageState.chunks);
            if (messageState.compressed && compression.perMessageDeflate) {
              try {
                content = inflatePerMessageDeflateMessage(content);
              } catch {
                closeBoth("websocket-permessage-deflate");
                return;
              }
            }
            const result = inspectWebSocketBinaryMessage(content, targetUrl, processInfo, remotePort, direction);
            if (result.blocked) {
              closeBoth(result.reason || "websocket-policy");
              return;
            }
            for (const frame of messageState.rawFrames) {
              destination.write(frame);
            }
          }
          messageState = null;
        }
      } else {
        destination.write(rawFrame);
      }
    }
  });
}
function parseHttpResponseHeader(buffer) {
  const marker = buffer.indexOf("\r\n\r\n");
  if (marker < 0) return null;
  const headerText = buffer.subarray(0, marker + 4).toString("latin1");
  const firstLine = headerText.split("\r\n", 1)[0] || "";
  const match = /^HTTP\/\d+\.\d+\s+(\d+)/i.exec(firstLine);
  return {
    headerEnd: marker + 4,
    statusCode: match ? Number(match[1]) : 0
  };
}
function handleUpgrade(req, clientSocket, head, forcedScheme) {
  const targetUrl = buildTargetUrl(req, forcedScheme);
  const processInfo = lookupSocketProcess(clientSocket);
  console.log(`[netproxy] upgrade request ${req.method || "GET"} ${targetUrl.toString()} scheme=${forcedScheme || "http"} transparent=${clientSocket.__psTransparent ? "yes" : "no"}`);
  const decision = applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    req.headers,
    "",
    "",
    state.policy.blockedHttpHeaders || [],
    [],
    [],
    [],
    []
  ), processInfo, "outbound");
  recordProxyAudit(
    "http_request",
    decision.blocked ? "blocked" : "logged",
    `WS ${targetUrl.toString()}`,
    processInfo,
    targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "wss:" || targetUrl.protocol === "https:" ? 443 : 80,
    decision.reason
  );
  if (decision.blocked) {
    clientSocket.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    clientSocket.destroy();
    return;
  }
  const closeBoth = (reason) => {
    const closeFrame = createCloseFrame(1008, reason.slice(0, 64));
    try {
      clientSocket.write(closeFrame);
    } catch {
    }
    try {
      upstream.write(closeFrame);
    } catch {
    }
    setTimeout(() => {
      try {
        clientSocket.destroy();
      } catch {
      }
      try {
        upstream.destroy();
      } catch {
      }
    }, 50);
  };
  const upstream = targetUrl.protocol === "wss:" || forcedScheme === "https" ? tls.connect(
    targetUrl.port ? Number(targetUrl.port) : 443,
    targetUrl.hostname,
    { rejectUnauthorized: true, servername: targetUrl.hostname },
    () => {
      console.log(`[netproxy] upstream websocket connect secure ${targetUrl.host}`);
      upstream.write(buildUpgradeRequest(targetUrl, req));
      if (head.length > 0) upstream.write(head);
    }
  ) : net.connect(
    targetUrl.port ? Number(targetUrl.port) : 80,
    targetUrl.hostname,
    () => {
      console.log(`[netproxy] upstream websocket connect plain ${targetUrl.host}`);
      upstream.write(buildUpgradeRequest(targetUrl, req));
      if (head.length > 0) upstream.write(head);
    }
  );
  let responseBuffer = Buffer.alloc(0);
  const onHandshakeData = (chunk) => {
    responseBuffer = Buffer.concat([responseBuffer, chunk]);
    const parsed = parseHttpResponseHeader(responseBuffer);
    if (!parsed) {
      return;
    }
    upstream.off("data", onHandshakeData);
    console.log(`[netproxy] websocket handshake response ${parsed.statusCode} ${targetUrl.toString()}`);
    const headerChunk = responseBuffer.subarray(0, parsed.headerEnd);
    const leftover = responseBuffer.subarray(parsed.headerEnd);
    const compression = parseWebSocketCompressionOptions(headerChunk.toString("latin1"));
    clientSocket.write(headerChunk);
    if (parsed.statusCode !== 101) {
      if (leftover.length > 0) {
        clientSocket.write(leftover);
      }
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
      return;
    }
    attachWebSocketInspector(
      clientSocket,
      upstream,
      targetUrl,
      processInfo,
      "c2s",
      targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "wss:" || targetUrl.protocol === "https:" ? 443 : 80,
      compression,
      closeBoth
    );
    attachWebSocketInspector(
      upstream,
      clientSocket,
      targetUrl,
      processInfo,
      "s2c",
      targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "wss:" || targetUrl.protocol === "https:" ? 443 : 80,
      compression,
      closeBoth
    );
    if (leftover.length > 0) {
      upstream.emit("data", leftover);
    }
  };
  upstream.on("data", onHandshakeData);
  upstream.on("error", () => clientSocket.destroy());
  clientSocket.on("error", () => upstream.destroy());
}
function enableSystemProxy() {
  const proxy = `${state.config.host}:${state.config.port}`;
  const refreshScript = `
Add-Type -Namespace WinInet -Name NativeMethods -MemberDefinition @"
[DllImport("wininet.dll", SetLastError=true)]
public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
"@
[WinInet.NativeMethods]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
[WinInet.NativeMethods]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
`;
  saveSystemProxyBackup();
  (0, import_node_child_process.execFileSync)("reg", [
    "add",
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
    "/v",
    "ProxyEnable",
    "/t",
    "REG_DWORD",
    "/d",
    "1",
    "/f"
  ], { stdio: "ignore" });
  (0, import_node_child_process.execFileSync)("reg", [
    "add",
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
    "/v",
    "ProxyServer",
    "/t",
    "REG_SZ",
    "/d",
    proxy,
    "/f"
  ], { stdio: "ignore" });
  runPowerShell(refreshScript);
}
function disableSystemProxy() {
  const refreshScript = `
Add-Type -Namespace WinInet -Name NativeMethods -MemberDefinition @"
[DllImport("wininet.dll", SetLastError=true)]
public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
"@
[WinInet.NativeMethods]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
[WinInet.NativeMethods]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
`;
  restoreSystemProxyBackup();
  runPowerShell(refreshScript);
}
function createHttpsMitmServer() {
  ensureRootCertificate();
  return tls.createServer(
    {
      SNICallback: (servername, callback) => {
        try {
          callback(null, getSecureContext(servername || "localhost"));
        } catch (error) {
          callback(error);
        }
      },
      pfx: (0, import_node_fs3.readFileSync)(getLeafPfxPath("localhost")),
      passphrase: getCertificatePassword(),
      ALPNProtocols: ["http/1.1"]
    },
    (secureSocket) => {
      console.log(
        `[netproxy] tls secure connection servername=${String(secureSocket.servername || "")} remote=${normalizeAddress(secureSocket.remoteAddress)}:${secureSocket.remotePort}`
      );
      state.httpsParserServer?.emit("connection", secureSocket);
    }
  );
}
function syncKernelRedirectConfig(enabled) {
  const addon = getAddon();
  if (!addon || !isAddonLoaded() || !addon.dlp?.kernel_comm?.setRedirectConfig) {
    return;
  }
  addon.dlp.kernel_comm.setRedirectConfig({
    enabled,
    proxyProcessId: process.pid,
    proxyPort: state.config.port,
    addressFamily: getAddressFamily(state.config.host),
    proxyAddress: state.config.host
  });
  console.log(`[netproxy] kernel redirect ${enabled ? "enabled" : "disabled"} endpoint=${state.config.host}:${state.config.port} pid=${process.pid}`);
}
function parseClientHelloSni(data) {
  try {
    if (data.length < 9 || data[0] !== 22 || data[5] !== 1) return "";
    let offset = 9 + 2 + 32;
    if (offset >= data.length) return "";
    offset += 1 + data[offset];
    if (offset + 2 > data.length) return "";
    offset += 2 + data.readUInt16BE(offset);
    if (offset >= data.length) return "";
    offset += 1 + data[offset];
    if (offset + 2 > data.length) return "";
    const extensionsEnd = Math.min(data.length, offset + 2 + data.readUInt16BE(offset));
    offset += 2;
    while (offset + 4 <= extensionsEnd) {
      const type = data.readUInt16BE(offset);
      const length = data.readUInt16BE(offset + 2);
      offset += 4;
      if (offset + length > extensionsEnd) return "";
      if (type === 0 && length >= 5) {
        let nameOffset = offset + 2;
        const listEnd = Math.min(offset + length, nameOffset + data.readUInt16BE(offset));
        while (nameOffset + 3 <= listEnd) {
          const nameType = data[nameOffset];
          const nameLength = data.readUInt16BE(nameOffset + 1);
          nameOffset += 3;
          if (nameOffset + nameLength > listEnd) return "";
          if (nameType === 0) return data.subarray(nameOffset, nameOffset + nameLength).toString("ascii").toLowerCase();
          nameOffset += nameLength;
        }
      }
      offset += length;
    }
  } catch {
  }
  return "";
}
function dispatchIncomingSocket(socket) {
  socket.once("data", (firstChunk) => {
    const firstByte = firstChunk[0];
    const isTls = firstByte === 22 || firstByte === 128;
    console.log(`[netproxy] ingress ${isTls ? "tls" : "http"} remote=${normalizeAddress(socket.remoteAddress)}:${socket.remotePort} local=${normalizeAddress(socket.localAddress)}:${socket.localPort} transparent=${socket.__psTransparent ? "yes" : "no"}`);
    if (isTls) {
      const processInfo = lookupSocketProcess(socket);
      const destination = socket.__psOriginalDestination || queryTransparentOriginalDestination(socket, processInfo) || void 0;
      const sni = parseClientHelloSni(firstChunk);
      if (destination && sni && shouldBypassHttpsInspection(sni, processInfo)) {
        const upstream = net.connect(destination.port, destination.address, () => {
          recordProxyAudit("network_connect", "logged", `TLS ${sni}`, processInfo, destination.port, "https-transparent-compatibility-bypass");
          upstream.write(firstChunk);
          socket.pipe(upstream);
          upstream.pipe(socket);
        });
        upstream.on("error", () => socket.destroy());
        return;
      }
      socket.unshift(firstChunk);
      state.httpsServer?.emit("connection", socket);
    } else {
      socket.unshift(firstChunk);
      state.httpServer?.emit("connection", socket);
    }
  });
}
function attachProxyServers() {
  state.httpServer = http.createServer((req, res) => {
    void handleProxyRequest(req, res);
  });
  state.httpsParserServer = http.createServer((req, res) => {
    console.log(`[netproxy] https parser request ${req.method || "GET"} ${String(req.url || "")}`);
    void handleProxyRequest(req, res, "https");
  });
  state.httpsServer = createHttpsMitmServer();
  state.frontServer = net.createServer((socket) => {
    state.connections.add(socket);
    socket.once("close", () => state.connections.delete(socket));
    const processInfo = lookupSocketProcess(socket);
    const originalDestination = queryTransparentOriginalDestination(socket, processInfo);
    if (originalDestination) {
      ;
      socket.__psTransparent = true;
      socket.__psOriginalDestination = originalDestination;
      socket.__psTargetHost = `${originalDestination.address}:${originalDestination.port}`;
    }
    dispatchIncomingSocket(socket);
  });
  state.httpServer.on("upgrade", (req, socket, head) => {
    handleUpgrade(req, socket, head, "http");
  });
  state.httpsParserServer.on("upgrade", (req, socket, head) => {
    handleUpgrade(req, socket, head, "https");
  });
  state.httpServer.on("connect", (req, clientSocket, head) => {
    const authority = String(req.url || "");
    const [host, portText] = authority.split(":");
    const port = Number(portText || 443);
    const processInfo = lookupSocketProcess(clientSocket);
    const blockedDomain = (state.policy.blockedDomains || []).find((rule) => domainMatches(host, rule));
    const connectDecision = applyUnifiedNetworkPolicy({
      blocked: !!blockedDomain,
      reason: blockedDomain ? `domain:${blockedDomain}` : void 0
    }, processInfo, "outbound");
    if (connectDecision.blocked) {
      recordProxyAudit("network_connect", "blocked", `domain:${host}`, processInfo, port, connectDecision.reason);
      clientSocket.end(
        "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
      );
      return;
    }
    const compatibilityBypass = shouldBypassHttpsInspection(host, processInfo);
    const shouldMitmPort = !compatibilityBypass && requiresHttpsMitm() && (port === 443 || port === 18443 || host === "127.0.0.1" && port >= 1024);
    if (!state.config.mitmEnabled || !shouldMitmPort) {
      const upstream = net.connect(port, host, () => {
        recordProxyAudit(
          "network_connect",
          "logged",
          `CONNECT ${authority}`,
          processInfo,
          port,
          compatibilityBypass ? "https-compatibility-bypass" : "tunnel-no-inspection-rules"
        );
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length > 0) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on("error", () => clientSocket.destroy());
      return;
    }
    try {
      const secureContext = getSecureContext(host || "localhost");
      clientSocket.__psTargetHost = authority;
      clientSocket.__psProcessInfo = processInfo;
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      const secureSocket = new tls.TLSSocket(clientSocket, {
        isServer: true,
        secureContext
      });
      secureSocket.__psTargetHost = authority;
      secureSocket.__psProcessInfo = processInfo;
      secureSocket.on("error", () => secureSocket.destroy());
      if (head.length > 0) {
        secureSocket.unshift(head);
      }
      console.log(`[netproxy] explicit CONNECT MITM host=${authority}`);
      recordProxyAudit("network_connect", "logged", `MITM ${authority}`, processInfo, port);
      state.httpsParserServer?.emit("connection", secureSocket);
    } catch {
      clientSocket.destroy();
    }
  });
}
function updateLocalProxyPolicy(policy) {
  state.policy = { ...policy };
}
function getLocalProxyStatus() {
  return {
    running: state.running,
    config: { ...state.config },
    rootCertificatePath: getRootCerPath()
  };
}
function getProxyCertificateStatus() {
  try {
    const store = queryRootCertificateStatus();
    let lifecycle = null;
    try {
      lifecycle = JSON.parse((0, import_node_fs3.readFileSync)(certificateLifecyclePath(), "utf8"));
    } catch {
    }
    return {
      available: true,
      ...store,
      subject: ROOT_CA_SUBJECT,
      rootCertificatePath: getRootCerPath(),
      lifecyclePath: certificateLifecyclePath(),
      lifecycle,
      rotationDue: !!store.notAfter && Date.parse(store.notAfter) <= Date.now() + 90 * 864e5,
      privateKeyExportable: false,
      firefoxEnterpriseRoots: queryFirefoxEnterpriseRoots().value === 1
    };
  } catch (error) {
    return { available: false, error: error?.message || String(error) };
  }
}
function resetCertificateRuntime() {
  certificatePassword = null;
  rootCertificateCheckedAt = 0;
  certificateDirectorySecured = false;
  state.leafCache.clear();
  state.certDir = "";
}
function removeCertificateDirectory() {
  const directory = state.certDir || (0, import_node_path5.join)(import_electron5.app.getPath("userData"), "mitm-v2");
  const expected = (0, import_node_path5.join)(import_electron5.app.getPath("userData"), "mitm-v2");
  if (directory.toLowerCase() !== expected.toLowerCase()) {
    throw new Error(`MITM_CERTIFICATE_DIRECTORY_INVALID:${directory}`);
  }
  if ((0, import_node_fs3.existsSync)(directory)) (0, import_node_fs3.rmSync)(directory, { recursive: true, force: true });
  resetCertificateRuntime();
}
async function rotateProxyCertificateAuthority() {
  const wasRunning = state.running;
  const previousConfig = { ...state.config };
  const previousStatus = getProxyCertificateStatus();
  try {
    if (wasRunning) await stopLocalProxy();
    try {
      const lifecycle = JSON.parse((0, import_node_fs3.readFileSync)(certificateLifecyclePath(), "utf8"));
      firefoxEnterpriseRootsPrevious = lifecycle?.firefoxEnterpriseRootsPrevious || firefoxEnterpriseRootsPrevious;
    } catch {
    }
    removeRootCertificateFromStores();
    removeCertificateDirectory();
    ensureRootCertificate();
    ensureLeafCertificate("localhost");
    const result = getProxyCertificateStatus();
    writeCertificateLifecycle(
      "rotate",
      result,
      previousStatus.thumbprint ? [previousStatus.thumbprint] : []
    );
    return result;
  } finally {
    if (wasRunning && !state.running) await startLocalProxy(previousConfig);
  }
}
async function repairProxyCertificateAuthority() {
  rootCertificateCheckedAt = 0;
  ensureRootCertificate();
  ensureLeafCertificate("localhost");
  const result = getProxyCertificateStatus();
  writeCertificateLifecycle("repair", result);
  return result;
}
async function uninstallProxyCertificateAuthority() {
  if (state.running) await stopLocalProxy();
  let lifecycle = null;
  try {
    lifecycle = JSON.parse((0, import_node_fs3.readFileSync)(certificateLifecyclePath(), "utf8"));
  } catch {
  }
  removeRootCertificateFromStores();
  restoreFirefoxEnterpriseRoots(lifecycle?.firefoxEnterpriseRootsPrevious || firefoxEnterpriseRootsPrevious);
  removeCertificateDirectory();
  return { success: true, installed: false, subject: ROOT_CA_SUBJECT };
}
async function startLocalProxy(config) {
  if (state.running) {
    if (config?.installSystemProxy === true && !state.config.installSystemProxy) {
      state.config.installSystemProxy = true;
      enableSystemProxy();
    }
    return getLocalProxyStatus();
  }
  state.config = {
    ...state.config,
    ...config,
    host: config?.host || state.config.host,
    port: config?.port || state.config.port,
    mitmEnabled: config?.mitmEnabled ?? state.config.mitmEnabled,
    installSystemProxy: config?.installSystemProxy ?? state.config.installSystemProxy,
    enabled: true
  };
  ensureRootCertificate();
  ensureLeafCertificate("localhost");
  attachProxyServers();
  await new Promise((resolve, reject) => {
    state.frontServer?.once("error", reject);
    state.frontServer?.listen(state.config.port, state.config.host, () => resolve());
  });
  state.running = true;
  syncKernelRedirectConfig(true);
  if (state.config.installSystemProxy) {
    enableSystemProxy();
  }
  recordExternalNetEvent({
    type: "network_connect",
    action: "logged",
    processName: "local_proxy",
    processId: process.pid,
    url: `proxy://${state.config.host}:${state.config.port}`,
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    timestampMs: Date.now(),
    remotePort: state.config.port,
    localPort: state.config.port,
    protocol: 6
  });
  return getLocalProxyStatus();
}
async function stopLocalProxy() {
  if (!state.running) {
    return getLocalProxyStatus();
  }
  if (state.config.installSystemProxy) {
    disableSystemProxy();
  }
  syncKernelRedirectConfig(false);
  for (const socket of state.connections) {
    socket.destroy();
  }
  state.connections.clear();
  for (const session of state.http2Sessions.values()) {
    try {
      session.close();
    } catch {
    }
  }
  state.http2Sessions.clear();
  await Promise.all([
    new Promise((resolve) => state.frontServer?.close(() => resolve()) ?? resolve()),
    new Promise((resolve) => state.httpServer?.close(() => resolve()) ?? resolve()),
    new Promise((resolve) => state.httpsParserServer?.close(() => resolve()) ?? resolve()),
    new Promise((resolve) => state.httpsServer?.close(() => resolve()) ?? resolve())
  ]);
  state.frontServer = null;
  state.httpServer = null;
  state.httpsParserServer = null;
  state.httpsServer = null;
  state.running = false;
  state.leafCache.clear();
  recordExternalNetEvent({
    type: "network_disconnect",
    action: "logged",
    processName: "local_proxy",
    processId: process.pid,
    url: `proxy://${state.config.host}:${state.config.port}`,
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    timestampMs: Date.now(),
    remotePort: state.config.port,
    localPort: state.config.port,
    protocol: 6
  });
  return getLocalProxyStatus();
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  getLocalProxyStatus,
  getProxyCertificateStatus,
  repairProxyCertificateAuthority,
  rotateProxyCertificateAuthority,
  startLocalProxy,
  stopLocalProxy,
  uninstallProxyCertificateAuthority,
  updateLocalProxyPolicy
});
