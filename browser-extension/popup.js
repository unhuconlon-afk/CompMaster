document.addEventListener("DOMContentLoaded", () => {
  const nativeStatusEl = document.getElementById("native-status");
  const tabListEl = document.getElementById("tab-list");
  const addTabBtn = document.getElementById("add-tab-btn");
  const allowAllTabsChk = document.getElementById("allow-all-tabs-chk");

  function updateStatus() {
    chrome.runtime.sendMessage({ action: "get_status" }, (response) => {
      if (chrome.runtime.lastError || !response) {
        nativeStatusEl.textContent = "Disconnected";
        nativeStatusEl.className = "badge disconnected";
        tabListEl.innerHTML = "<li>Error loading status</li>";
        return;
      }

      if (allowAllTabsChk) {
        allowAllTabsChk.checked = !!response.allowAllTabs;
      }

      if (response.nativeConnected) {
        nativeStatusEl.textContent = "Connected";
        nativeStatusEl.className = "badge connected";
      } else {
        nativeStatusEl.textContent = "Disconnected";
        nativeStatusEl.className = "badge disconnected";
      }

      const tabs = response.agentTabs || [];
      if (tabs.length === 0) {
        tabListEl.innerHTML = "<li>No tabs in Agent Workspace</li>";
      } else {
        tabListEl.innerHTML = "";
        tabs.forEach(t => {
          const li = document.createElement("li");
          li.textContent = t.title ? `${t.title} (${t.url})` : t.url;
          tabListEl.appendChild(li);
        });
      }
    });
  }

  addTabBtn.addEventListener("click", () => {
    chrome.runtime.sendMessage({ action: "add_active_tab_to_group" }, (response) => {
      updateStatus();
    });
  });

  if (allowAllTabsChk) {
    allowAllTabsChk.addEventListener("change", () => {
      chrome.runtime.sendMessage(
        { action: "set_allow_all_tabs", enabled: !!allowAllTabsChk.checked },
        () => updateStatus()
      );
    });
  }

  updateStatus();
  setInterval(updateStatus, 2000);
});
