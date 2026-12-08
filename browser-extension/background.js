const AGENT_GROUP_TITLE = "Agent Workspace";
const BLESSED_GROUPS_STORAGE_KEY = "cu_blessed_group_ids";
const ALLOW_ALL_TABS_STORAGE_KEY = "cu_allow_all_tabs";
const L3_URL_PATTERNS = [
  "chrome://",
  "chrome-extension://",
  "edge://",
  "about:",
  "password-manager"
];

let nativePort = null;
const sessionMap = new Map(); // tabId -> { tabId, attached, oopifs: Map<sessionId, {sessionId, frameId, url, origin}> }
const sessionToTab = new Map(); // sessionId -> tabId
const blessedGroupIds = new Set(); // Only group IDs created/blessed via popup user gesture
let allowAllTabs = false; // Only toggled via popup user gesture
let blessedHydrated = false;

async function hydrateBlessedGroups() {
  if (blessedHydrated) return;
  blessedHydrated = true;
  try {
    if (chrome.storage && chrome.storage.session) {
      const data = await chrome.storage.session.get([BLESSED_GROUPS_STORAGE_KEY, ALLOW_ALL_TABS_STORAGE_KEY]);
      const ids = data?.[BLESSED_GROUPS_STORAGE_KEY];
      if (Array.isArray(ids)) {
        for (const gid of ids) blessedGroupIds.add(gid);
      }
      allowAllTabs = !!data?.[ALLOW_ALL_TABS_STORAGE_KEY];
    }
  } catch (e) {}
}

async function persistBlessedGroups() {
  try {
    if (chrome.storage && chrome.storage.session) {
      await chrome.storage.session.set({
        [BLESSED_GROUPS_STORAGE_KEY]: Array.from(blessedGroupIds),
        [ALLOW_ALL_TABS_STORAGE_KEY]: allowAllTabs
      });
    }
  } catch (e) {}
}

function isL3RestrictedUrl(url) {
  if (!url) return false;
  const low = String(url).toLowerCase();
  return L3_URL_PATTERNS.some((p) => low.startsWith(p) || low.includes(p));
}

function connectNative() {
  if (nativePort) {
    try {
      nativePort.disconnect();
    } catch (e) {}
    nativePort = null;
  }

  try {
    nativePort = chrome.runtime.connectNative("com.cu.bridge");
    nativePort.onMessage.addListener(onNativeMessage);
    nativePort.onDisconnect.addListener(() => {
      console.warn("Native host disconnected:", chrome.runtime.lastError);
      nativePort = null;
    });
  } catch (err) {
    console.error("Failed to connect native host:", err);
  }
}

// Keepalive and Reconnect Alarm
chrome.alarms.create("cu_keepalive", { periodInMinutes: 0.4 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "cu_keepalive") {
    if (!nativePort) {
      connectNative();
    } else {
      try {
        nativePort.postMessage({ type: "ping" });
      } catch (err) {
        console.warn("Ping failed, reconnecting:", err);
        connectNative();
      }
    }
  }
});

connectNative();

// Popup-only user gesture helper to create/bind the blessed Agent Workspace group
async function ensureAgentGroup(tabId) {
  await hydrateBlessedGroups();
  try {
    const tab = await chrome.tabs.get(tabId);
    if (!tab || isL3RestrictedUrl(tab.url)) {
      return { inGroup: false, status: "DENIED_L3_ORIGIN" };
    }

    if (tab.groupId !== chrome.tabGroups.TAB_GROUP_ID_NONE) {
      const group = await chrome.tabGroups.get(tab.groupId);
      if (group && group.title === AGENT_GROUP_TITLE) {
        blessedGroupIds.add(group.id);
        await persistBlessedGroups();
        return { inGroup: true, groupId: group.id };
      }
    }

    const groups = await chrome.tabGroups.query({ windowId: tab.windowId });
    let targetGroup = groups.find((g) => g.title === AGENT_GROUP_TITLE && blessedGroupIds.has(g.id));

    if (targetGroup) {
      await chrome.tabs.group({ groupId: targetGroup.id, tabIds: [tabId] });
      blessedGroupIds.add(targetGroup.id);
      await persistBlessedGroups();
      return { inGroup: true, groupId: targetGroup.id };
    }

    const newGroupId = await chrome.tabs.group({ tabIds: [tabId] });
    await chrome.tabGroups.update(newGroupId, { title: AGENT_GROUP_TITLE, color: "blue" });
    blessedGroupIds.add(newGroupId);
    await persistBlessedGroups();
    return { inGroup: true, groupId: newGroupId };
  } catch (err) {
    console.error("Error ensuring agent group:", err);
    return { inGroup: false };
  }
}

async function checkTabGroupAuthorization(tabId) {
  await hydrateBlessedGroups();
  try {
    const tab = await chrome.tabs.get(tabId);
    if (!tab) {
      return { ok: false, status: "DENIED_OUTSIDE_TAB_GROUP" };
    }
    if (isL3RestrictedUrl(tab.url)) {
      return { ok: false, status: "DENIED_L3_ORIGIN" };
    }
    if (allowAllTabs) {
      return { ok: true, tab, unrestricted: true };
    }
    if (tab.groupId === chrome.tabGroups.TAB_GROUP_ID_NONE) {
      return { ok: false, status: "DENIED_OUTSIDE_TAB_GROUP" };
    }
    const group = await chrome.tabGroups.get(tab.groupId);
    if (!group || group.title !== AGENT_GROUP_TITLE || !blessedGroupIds.has(group.id)) {
      return { ok: false, status: "DENIED_OUTSIDE_TAB_GROUP" };
    }
    return { ok: true, tab, group };
  } catch (err) {
    return { ok: false, status: "DENIED_OUTSIDE_TAB_GROUP" };
  }
}

function sendCdp(target, method, params = {}) {
  return new Promise((resolve, reject) => {
    chrome.debugger.sendCommand(target, method, params, (result) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else {
        resolve(result || {});
      }
    });
  });
}

// CDP Debugger Attach with Recursive OOPIF support
async function attachDebugger(tabId) {
  const auth = await checkTabGroupAuthorization(tabId);
  if (!auth.ok) {
    return { ok: false, status: auth.status };
  }

  const debugee = { tabId };
  if (sessionMap.has(tabId) && sessionMap.get(tabId).attached) {
    return { ok: true };
  }

  return new Promise((resolve) => {
    chrome.debugger.attach(debugee, "1.3", async () => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, status: chrome.runtime.lastError.message });
        return;
      }

      sessionMap.set(tabId, { tabId, attached: true, oopifs: new Map() });

      chrome.debugger.sendCommand(debugee, "Target.setAutoAttach", {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true
      }, () => {
        resolve({ ok: true });
      });
    });
  });
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  if (method === "Target.attachedToTarget") {
    const sessionId = params.sessionId;
    const tabId = source.tabId;
    const info = params.targetInfo || {};
    let origin = "";
    try {
      origin = info.url ? new URL(info.url).origin : "";
    } catch (e) {}
    if (tabId && sessionMap.has(tabId)) {
      sessionMap.get(tabId).oopifs.set(sessionId, {
        sessionId,
        frameId: info.targetId || sessionId,
        url: info.url || "",
        origin
      });
      sessionToTab.set(sessionId, tabId);
    }
  } else if (method === "Target.detachedFromTarget") {
    const sessionId = params.sessionId;
    sessionToTab.delete(sessionId);
    for (const info of sessionMap.values()) {
      info.oopifs.delete(sessionId);
    }
  }
});

// Native message handler (host/agent channel)
async function onNativeMessage(message) {
  const { id, action, tabId, expectedOrigin, params } = message || {};
  if (!id || !action) return;

  try {
    let result = { ok: false, status: "UNKNOWN_ACTION" };

    // Security #4: Never permit native host / agent to pull arbitrary user tabs or enable allowAllTabs
    if (action === "add_active_tab_to_group" || action === "set_allow_all_tabs") {
      sendNativeResponse(id, { ok: false, status: "DENIED_USER_GESTURE_REQUIRED" });
      return;
    }

    if (action === "get_status") {
      const tabs = await chrome.tabs.query({});
      const agentTabs = [];
      for (const t of tabs) {
        const auth = await checkTabGroupAuthorization(t.id);
        if (auth.ok) {
          agentTabs.push({ id: t.id, url: t.url, title: t.title });
        }
      }
      result = { ok: true, agentTabs, nativeConnected: !!nativePort };
      sendNativeResponse(id, result);
      return;
    }

    if (!tabId) {
      sendNativeResponse(id, { ok: false, status: "MISSING_TAB_ID" });
      return;
    }

    const auth = await checkTabGroupAuthorization(tabId);
    if (!auth.ok) {
      sendNativeResponse(id, { ok: false, status: auth.status });
      return;
    }

    const attachRes = await attachDebugger(tabId);
    if (!attachRes.ok) {
      sendNativeResponse(id, attachRes);
      return;
    }

    result = await executeCDPAction(tabId, action, { ...(params || {}), expectedOrigin: expectedOrigin || params?.expectedOrigin || "" });
    sendNativeResponse(id, result);
  } catch (err) {
    sendNativeResponse(id, { ok: false, status: err.message || String(err) });
  }
}

function sendNativeResponse(id, response) {
  if (nativePort) {
    try {
      nativePort.postMessage({ id, ...response });
    } catch (e) {
      console.error("Failed to send native response:", e);
    }
  }
}

async function verifyTargetOrigin(tabId, targetSessionId, expectedOrigin) {
  if (!expectedOrigin) {
    return { ok: false, status: "MISSING_EXPECTED_ORIGIN" };
  }
  const auth = await checkTabGroupAuthorization(tabId);
  if (!auth.ok) {
    return auth;
  }

  if (targetSessionId) {
    const info = sessionMap.get(tabId);
    if (!info || !info.oopifs.has(targetSessionId)) {
      return { ok: false, status: "TOCTOU_ORIGIN_CHANGED" };
    }
    const doc = await sendCdp({ tabId, sessionId: targetSessionId }, "DOM.getDocument", { depth: 0 });
    const frameUrl = doc?.root?.documentURL || "";
    if (!frameUrl || isL3RestrictedUrl(frameUrl)) {
      return { ok: false, status: "DENIED_L3_ORIGIN" };
    }
    try {
      if (new URL(frameUrl).origin !== expectedOrigin) {
        return { ok: false, status: "TOCTOU_ORIGIN_CHANGED" };
      }
    } catch (e) {
      return { ok: false, status: "INVALID_ORIGIN" };
    }
    return { ok: true };
  }

  const freshTab = await chrome.tabs.get(tabId);
  if (!freshTab || !freshTab.url || isL3RestrictedUrl(freshTab.url)) {
    return { ok: false, status: isL3RestrictedUrl(freshTab?.url) ? "DENIED_L3_ORIGIN" : "TAB_NOT_FOUND" };
  }
  try {
    if (new URL(freshTab.url).origin !== expectedOrigin) {
      return { ok: false, status: "TOCTOU_ORIGIN_CHANGED" };
    }
  } catch (e) {
    return { ok: false, status: "INVALID_ORIGIN" };
  }
  return { ok: true };
}

function collectSubtreeBackendIds(node, outSet) {
  if (!node || typeof node !== "object") return;
  if (node.backendNodeId !== undefined && node.backendNodeId !== null) {
    outSet.add(node.backendNodeId);
  }
  if (Array.isArray(node.children)) {
    for (const c of node.children) collectSubtreeBackendIds(c, outSet);
  }
  if (Array.isArray(node.shadowRoots)) {
    for (const s of node.shadowRoots) collectSubtreeBackendIds(s, outSet);
  }
}

const CDP_MODIFIER_BIT = {
  Alt: 1,
  Ctrl: 2,
  Win: 4,
  Shift: 8
};

const CDP_MODIFIER_ORDER = ["Ctrl", "Shift", "Alt", "Win"];

const CDP_MODIFIER_ALIASES = {
  ctrl: "Ctrl",
  control: "Ctrl",
  lctrl: "Ctrl",
  rctrl: "Ctrl",
  shift: "Shift",
  lshift: "Shift",
  rshift: "Shift",
  alt: "Alt",
  menu: "Alt",
  option: "Alt",
  lalt: "Alt",
  ralt: "Alt",
  win: "Win",
  windows: "Win",
  meta: "Win",
  super: "Win",
  cmd: "Win",
  command: "Win",
  lwin: "Win",
  rwin: "Win"
};

const CDP_MAIN_KEY_ALIASES = {
  enter: "Enter",
  return: "Enter",
  esc: "Esc",
  escape: "Esc",
  tab: "Tab",
  space: "Space",
  spacebar: "Space",
  backspace: "Backspace",
  bs: "Backspace",
  bksp: "Backspace",
  back: "Backspace",
  delete: "Delete",
  del: "Delete",
  insert: "Insert",
  ins: "Insert",
  up: "Up",
  arrowup: "Up",
  down: "Down",
  arrowdown: "Down",
  left: "Left",
  arrowleft: "Left",
  right: "Right",
  arrowright: "Right",
  home: "Home",
  end: "End",
  pageup: "PageUp",
  pgup: "PageUp",
  prior: "PageUp",
  pagedown: "PageDown",
  pgdn: "PageDown",
  next: "PageDown",
  capslock: "CapsLock",
  caps: "CapsLock",
  numlock: "NumLock",
  scrolllock: "ScrollLock",
  printscreen: "PrintScreen",
  prtsc: "PrintScreen",
  pause: "Pause",
  break: "Pause",
  apps: "Apps",
  contextmenu: "Apps",
  plus: "Plus",
  "+": "Plus",
  equal: "Equals",
  equals: "Equals",
  "=": "Equals",
  minus: "Minus",
  dash: "Minus",
  "-": "Minus",
  comma: "Comma",
  ",": "Comma",
  period: "Period",
  dot: "Period",
  ".": "Period",
  slash: "Slash",
  "/": "Slash",
  backslash: "Backslash",
  "\\": "Backslash",
  semicolon: "Semicolon",
  ";": "Semicolon",
  quote: "Quote",
  apostrophe: "Quote",
  "'": "Quote",
  grave: "Backtick",
  backtick: "Backtick",
  "`": "Backtick",
  lbracket: "LeftBracket",
  openbracket: "LeftBracket",
  "[": "LeftBracket",
  rbracket: "RightBracket",
  closebracket: "RightBracket",
  "]": "RightBracket"
};

const CDP_KEY_MAP = (() => {
  const m = {
    Ctrl: { key: "Control", code: "ControlLeft", windowsVirtualKeyCode: 17 },
    Shift: { key: "Shift", code: "ShiftLeft", windowsVirtualKeyCode: 16 },
    Alt: { key: "Alt", code: "AltLeft", windowsVirtualKeyCode: 18 },
    Win: { key: "Meta", code: "MetaLeft", windowsVirtualKeyCode: 91 },
    Enter: { key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r", unmodifiedText: "\r" },
    Esc: { key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 },
    Tab: { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 },
    Space: { key: " ", code: "Space", windowsVirtualKeyCode: 32, text: " ", unmodifiedText: " " },
    Backspace: { key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 },
    Delete: { key: "Delete", code: "Delete", windowsVirtualKeyCode: 46 },
    Insert: { key: "Insert", code: "Insert", windowsVirtualKeyCode: 45 },
    Up: { key: "ArrowUp", code: "ArrowUp", windowsVirtualKeyCode: 38 },
    Down: { key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 },
    Left: { key: "ArrowLeft", code: "ArrowLeft", windowsVirtualKeyCode: 37 },
    Right: { key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 },
    Home: { key: "Home", code: "Home", windowsVirtualKeyCode: 36 },
    End: { key: "End", code: "End", windowsVirtualKeyCode: 35 },
    PageUp: { key: "PageUp", code: "PageUp", windowsVirtualKeyCode: 33 },
    PageDown: { key: "PageDown", code: "PageDown", windowsVirtualKeyCode: 34 },
    CapsLock: { key: "CapsLock", code: "CapsLock", windowsVirtualKeyCode: 20 },
    NumLock: { key: "NumLock", code: "NumLock", windowsVirtualKeyCode: 144 },
    ScrollLock: { key: "ScrollLock", code: "ScrollLock", windowsVirtualKeyCode: 145 },
    PrintScreen: { key: "PrintScreen", code: "PrintScreen", windowsVirtualKeyCode: 44 },
    Pause: { key: "Pause", code: "Pause", windowsVirtualKeyCode: 19 },
    Apps: { key: "ContextMenu", code: "ContextMenu", windowsVirtualKeyCode: 93 },
    Plus: { key: "+", code: "Equal", windowsVirtualKeyCode: 187, text: "+", unmodifiedText: "+" },
    Equals: { key: "=", code: "Equal", windowsVirtualKeyCode: 187, text: "=", unmodifiedText: "=" },
    Minus: { key: "-", code: "Minus", windowsVirtualKeyCode: 189, text: "-", unmodifiedText: "-" },
    Comma: { key: ",", code: "Comma", windowsVirtualKeyCode: 188, text: ",", unmodifiedText: "," },
    Period: { key: ".", code: "Period", windowsVirtualKeyCode: 190, text: ".", unmodifiedText: "." },
    Slash: { key: "/", code: "Slash", windowsVirtualKeyCode: 191, text: "/", unmodifiedText: "/" },
    Backslash: { key: "\\", code: "Backslash", windowsVirtualKeyCode: 220, text: "\\", unmodifiedText: "\\" },
    Semicolon: { key: ";", code: "Semicolon", windowsVirtualKeyCode: 186, text: ";", unmodifiedText: ";" },
    Quote: { key: "'", code: "Quote", windowsVirtualKeyCode: 222, text: "'", unmodifiedText: "'" },
    Backtick: { key: "`", code: "Backquote", windowsVirtualKeyCode: 192, text: "`", unmodifiedText: "`" },
    LeftBracket: { key: "[", code: "BracketLeft", windowsVirtualKeyCode: 219, text: "[", unmodifiedText: "[" },
    RightBracket: { key: "]", code: "BracketRight", windowsVirtualKeyCode: 221, text: "]", unmodifiedText: "]" }
  };
  for (let i = 0; i < 26; i++) {
    const ch = String.fromCharCode(65 + i);
    const low = ch.toLowerCase();
    m[ch] = { key: low, code: `Key${ch}`, windowsVirtualKeyCode: 65 + i, text: low, unmodifiedText: low };
  }
  for (let i = 0; i <= 9; i++) {
    const d = String(i);
    m[d] = { key: d, code: `Digit${d}`, windowsVirtualKeyCode: 48 + i, text: d, unmodifiedText: d };
    m[`Numpad${d}`] = { key: d, code: `Numpad${d}`, windowsVirtualKeyCode: 96 + i, isKeypad: true, text: d, unmodifiedText: d };
  }
  for (let f = 1; f <= 24; f++) {
    m[`F${f}`] = { key: `F${f}`, code: `F${f}`, windowsVirtualKeyCode: 111 + f };
  }
  return m;
})();

function normalizeCdpKeyCombo(raw) {
  if (raw === " ") {
    return { ok: true, canonical: "Space", modifiers: [], mainKey: "Space" };
  }
  let trimmed = String(raw || "").trim();
  if (!trimmed) {
    return { ok: false, status: "INVALID_KEY_SPEC", detail: "Empty key specification." };
  }
  let tokens;
  if (trimmed === "+") {
    tokens = ["+"];
  } else {
    if (trimmed.endsWith("++")) {
      trimmed = trimmed.slice(0, -1) + "Plus";
    }
    tokens = trimmed.split("+").map((p) => p.trim());
    if (tokens.some((t) => !t)) {
      return { ok: false, status: "INVALID_KEY_SPEC", detail: `Malformed '+' separator in '${raw}'.` };
    }
  }

  const modSet = new Set();
  let mainKey = "";
  for (const tok of tokens) {
    const low = tok.toLowerCase();
    if (CDP_MODIFIER_ALIASES[low]) {
      modSet.add(CDP_MODIFIER_ALIASES[low]);
      continue;
    }
    let canon = CDP_MAIN_KEY_ALIASES[low] || null;
    if (!canon && /^[A-Za-z0-9]$/.test(tok)) {
      canon = tok.toUpperCase();
    } else if (!canon && /^f([1-9]|1\d|2[0-4])$/i.test(tok)) {
      canon = `F${parseInt(tok.slice(1), 10)}`;
    } else if (!canon && /^numpad([0-9]|add|subtract|multiply|divide|decimal)$/i.test(tok)) {
      const suf = tok.slice(6).toLowerCase();
      canon = `Numpad${suf.charAt(0).toUpperCase()}${suf.slice(1)}`;
    }
    if (!canon || !CDP_KEY_MAP[canon]) {
      return { ok: false, status: "INVALID_KEY_SPEC", detail: `Unknown key '${tok}'.` };
    }
    if (mainKey) {
      return { ok: false, status: "INVALID_KEY_SPEC", detail: `Multiple main keys in '${raw}'.` };
    }
    mainKey = canon;
  }

  if (!mainKey) {
    return { ok: false, status: "INVALID_KEY_SPEC", detail: `Modifier-only combo '${raw}' is not allowed.` };
  }

  const modifiers = CDP_MODIFIER_ORDER.filter((m) => modSet.has(m));
  const canonical = modifiers.length ? `${modifiers.join("+")}+${mainKey}` : mainKey;
  return { ok: true, canonical, modifiers, mainKey };
}

async function dispatchCdpKeyCombo(debugee, comboStr, repeat = 1) {
  const norm = normalizeCdpKeyCombo(comboStr);
  if (!norm.ok) {
    return { ok: false, status: norm.status, detail: norm.detail };
  }

  const reps = Math.max(1, Math.min(20, Number(repeat) || 1));
  const mainDef = CDP_KEY_MAP[norm.mainKey];
  const pressedMods = [];
  let modMask = 0;

  for (const m of norm.modifiers) {
    const mDef = CDP_KEY_MAP[m];
    modMask |= CDP_MODIFIER_BIT[m] || 0;
    pressedMods.push(m);
    await sendCdp(debugee, "Input.dispatchKeyEvent", {
      type: "rawKeyDown",
      modifiers: modMask,
      key: mDef.key,
      code: mDef.code,
      windowsVirtualKeyCode: mDef.windowsVirtualKeyCode
    });
  }

  const hasNonShiftMod = norm.modifiers.some((m) => m !== "Shift");
  const hasShift = norm.modifiers.includes("Shift");

  try {
    for (let r = 0; r < reps; r++) {
      const downParams = {
        type: hasNonShiftMod ? "rawKeyDown" : "keyDown",
        modifiers: modMask,
        key: hasShift && /^[a-z]$/.test(mainDef.key) ? mainDef.key.toUpperCase() : mainDef.key,
        code: mainDef.code,
        windowsVirtualKeyCode: mainDef.windowsVirtualKeyCode
      };
      if (mainDef.isKeypad) {
        downParams.isKeypad = true;
      }
      if (!hasNonShiftMod && mainDef.text) {
        downParams.text = hasShift ? mainDef.text.toUpperCase() : mainDef.text;
        downParams.unmodifiedText = mainDef.unmodifiedText || mainDef.text;
      }
      await sendCdp(debugee, "Input.dispatchKeyEvent", downParams);

      await sendCdp(debugee, "Input.dispatchKeyEvent", {
        type: "keyUp",
        modifiers: modMask,
        key: downParams.key,
        code: mainDef.code,
        windowsVirtualKeyCode: mainDef.windowsVirtualKeyCode
      });
    }
  } finally {
    for (let i = pressedMods.length - 1; i >= 0; i--) {
      const m = pressedMods[i];
      const mDef = CDP_KEY_MAP[m];
      modMask &= ~(CDP_MODIFIER_BIT[m] || 0);
      try {
        await sendCdp(debugee, "Input.dispatchKeyEvent", {
          type: "keyUp",
          modifiers: modMask,
          key: mDef.key,
          code: mDef.code,
          windowsVirtualKeyCode: mDef.windowsVirtualKeyCode
        });
      } catch (e) {}
    }
  }

  return { ok: true, status: "CHANGED", canonical: norm.canonical };
}

async function executeCDPAction(tabId, action, params = {}) {
  const mainTarget = { tabId };

  switch (action) {
    case "browser_snapshot": {
      const t0 = performance.now();
      const tab = await chrome.tabs.get(tabId);
      let tabOrigin = "";
      try {
        tabOrigin = tab?.url ? new URL(tab.url).origin : "";
      } catch (e) {}

      const axTreeRes = await sendCdp(mainTarget, "Accessibility.getFullAXTree", {});
      await sendCdp(mainTarget, "DOM.getDocument", { depth: -1, pierce: true });

      const oopifTrees = [];
      const tabSession = sessionMap.get(tabId);
      if (tabSession && tabSession.oopifs) {
        for (const [sessionId, oInfo] of tabSession.oopifs.entries()) {
          try {
            const subTarget = { tabId, sessionId };
            const subAx = await sendCdp(subTarget, "Accessibility.getFullAXTree", {});
            oopifTrees.push({
              frameId: oInfo.frameId,
              sessionId,
              origin: oInfo.origin,
              axNodes: subAx.nodes || []
            });
          } catch (e) {}
        }
      }

      return {
        ok: true,
        tabInfo: {
          tabId,
          title: tab?.title || "",
          url: tab?.url || "",
          origin: tabOrigin
        },
        mainAxNodes: axTreeRes.nodes || [],
        oopifTrees,
        boxModels: {},
        scanMs: Math.round((performance.now() - t0) * 100) / 100
      };
    }

    case "browser_act": {
      const actType = (params.action || params.subAction || "").toLowerCase();
      const backendNodeId = params.backendDOMNodeId ?? params.backendNodeId ?? params.nodeId;
      const val = params.value ?? params.text ?? "";
      const targetOrigin = params.expectedOrigin || "";
      const targetSessionId = params.sessionId || null;
      const debugee = targetSessionId ? { tabId, sessionId: targetSessionId } : mainTarget;

      // 1. Mandatory expectedOrigin
      if (!targetOrigin) {
        return { ok: false, status: "MISSING_EXPECTED_ORIGIN" };
      }

      // 2. Mandatory backendDOMNodeId (no unfocused insertText or blind x,y clicks)
      if (backendNodeId === undefined || backendNodeId === null) {
        return { ok: false, status: "MISSING_BACKEND_NODE_ID" };
      }

      // 3. Per-frame / tab origin TOCTOU verification
      const originCheck = await verifyTargetOrigin(tabId, targetSessionId, targetOrigin);
      if (!originCheck.ok) {
        return originCheck;
      }

      // 4. Live element identity & enabled re-verification via Accessibility.getPartialAXTree
      const partialRes = await sendCdp(debugee, "Accessibility.getPartialAXTree", {
        backendNodeId,
        fetchRelatives: false
      });
      const axNodes = partialRes?.nodes || [];
      const liveNode = axNodes.find((n) => !n.ignored);
      if (!liveNode) {
        return { ok: false, status: "TOCTOU_ELEMENT_DRIFTED", detail: "Target AX node missing or ignored." };
      }
      const disabledProp = (liveNode.properties || []).find((p) => p.name === "disabled");
      if (disabledProp?.value?.value === true) {
        return { ok: false, status: "NO_EFFECT", detail: "Target control is disabled." };
      }
      if (params.expectedName) {
        const liveName = liveNode.name?.value || "";
        if (liveName !== params.expectedName) {
          return { ok: false, status: "TOCTOU_ELEMENT_DRIFTED", detail: `Expected '${params.expectedName}', got '${liveName}'.` };
        }
      }

      if (actType === "invoke" || actType === "click" || actType === "toggle" || actType === "select") {
        // 5a. Scroll into view and resolve live box model
        await sendCdp(debugee, "DOM.scrollIntoViewIfNeeded", { backendNodeId });
        const boxRes = await sendCdp(debugee, "DOM.getBoxModel", { backendNodeId });
        const content = boxRes?.model?.content;
        if (!content || content.length < 6) {
          return { ok: false, status: "BOX_MODEL_FAILED" };
        }
        const targetX = (content[0] + content[2]) / 2;
        const targetY = (content[1] + content[5]) / 2;

        // 5b. Anti-clickjacking hit-test via DOM.getNodeForLocation
        const desc = await sendCdp(debugee, "DOM.describeNode", { backendNodeId, depth: 3 });
        const allowedIds = new Set([backendNodeId]);
        collectSubtreeBackendIds(desc?.node, allowedIds);

        const hit = await sendCdp(debugee, "DOM.getNodeForLocation", {
          x: Math.round(targetX),
          y: Math.round(targetY),
          includeUserAgentShadowDOM: true
        });
        if (hit?.backendNodeId && !allowedIds.has(hit.backendNodeId)) {
          return { ok: false, status: "CLICKJACK_OVERLAY_DETECTED" };
        }

        // 5c. Final TOCTOU origin check immediately before dispatching input
        const finalOriginCheck = await verifyTargetOrigin(tabId, targetSessionId, targetOrigin);
        if (!finalOriginCheck.ok) {
          return finalOriginCheck;
        }

        const btn = params.button || "left";
        const clickCount = params.clickCount || 1;
        await sendCdp(debugee, "Input.dispatchMouseEvent", {
          type: "mousePressed",
          x: targetX,
          y: targetY,
          button: btn,
          clickCount
        });
        await sendCdp(debugee, "Input.dispatchMouseEvent", {
          type: "mouseReleased",
          x: targetX,
          y: targetY,
          button: btn,
          clickCount
        });
        return { ok: true, status: "CHANGED" };
      }

      if (actType === "set_value" || actType === "type" || actType === "inserttext" || actType === "type_text") {
        const textStr = String(val);
        if (textStr.length > 2048) {
          return { ok: false, status: "TEXT_TOO_LONG", detail: `Text length ${textStr.length} exceeds 2048.` };
        }
        await sendCdp(debugee, "DOM.focus", { backendNodeId });
        const finalOriginCheck = await verifyTargetOrigin(tabId, targetSessionId, targetOrigin);
        if (!finalOriginCheck.ok) {
          return finalOriginCheck;
        }
        await sendCdp(debugee, "Input.insertText", { text: textStr });
        return { ok: true, status: "CHANGED" };
      }

      if (actType === "press_key" || actType === "hotkey") {
        await sendCdp(debugee, "DOM.focus", { backendNodeId });
        const finalOriginCheck = await verifyTargetOrigin(tabId, targetSessionId, targetOrigin);
        if (!finalOriginCheck.ok) {
          return finalOriginCheck;
        }
        return await dispatchCdpKeyCombo(debugee, String(val), params.repeat || 1);
      }

      return { ok: false, status: "UNKNOWN_SUB_ACTION" };
    }

    case "browser_key": {
      const targetOrigin = params.expectedOrigin || "";
      const targetSessionId = params.sessionId || null;
      const debugee = targetSessionId ? { tabId, sessionId: targetSessionId } : mainTarget;

      if (!targetOrigin) {
        return { ok: false, status: "MISSING_EXPECTED_ORIGIN" };
      }
      const originCheck = await verifyTargetOrigin(tabId, targetSessionId, targetOrigin);
      if (!originCheck.ok) {
        return originCheck;
      }

      const mode = String(params.mode || params.action || "hotkey").trim().toLowerCase();
      const keysOrText = String(params.keys ?? params.keysOrText ?? params.value ?? params.text ?? "");

      if (mode === "type_text") {
        if (keysOrText.length > 2048) {
          return { ok: false, status: "TEXT_TOO_LONG", detail: `Text length ${keysOrText.length} exceeds 2048.` };
        }
        await sendCdp(debugee, "Input.insertText", { text: keysOrText });
        return { ok: true, status: "CHANGED" };
      }

      if (mode === "hotkey" || mode === "press_key" || mode === "key") {
        return await dispatchCdpKeyCombo(debugee, keysOrText, params.repeat || 1);
      }

      return { ok: false, status: "UNKNOWN_SUB_ACTION" };
    }

    default:
      return { ok: false, status: "UNKNOWN_CDP_ACTION" };
  }
}

// Popup-only message handler
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (sender?.id !== chrome.runtime.id) {
    sendResponse({ ok: false, status: "DENIED_UNTRUSTED_SENDER" });
    return false;
  }

  if (request.action === "get_status") {
    (async () => {
      await hydrateBlessedGroups();
      const tabs = await chrome.tabs.query({});
      const agentTabs = [];
      for (const t of tabs) {
        const auth = await checkTabGroupAuthorization(t.id);
        if (auth.ok) {
          agentTabs.push({ id: t.id, url: t.url, title: t.title });
        }
      }
      sendResponse({ ok: true, agentTabs, allowAllTabs, nativeConnected: !!nativePort });
    })();
    return true;
  }

  if (request.action === "set_allow_all_tabs") {
    (async () => {
      await hydrateBlessedGroups();
      allowAllTabs = !!request.enabled;
      await persistBlessedGroups();
      sendResponse({ ok: true, allowAllTabs });
    })();
    return true;
  }

  if (request.action === "add_active_tab_to_group") {
    (async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab) {
        sendResponse({ ok: false, status: "NO_ACTIVE_TAB" });
      } else {
        const res = await ensureAgentGroup(tab.id);
        sendResponse({ ok: res.inGroup, tabId: tab.id, status: res.status || "OK" });
      }
    })();
    return true;
  }
});
