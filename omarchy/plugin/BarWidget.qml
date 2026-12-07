import QtQuick
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

BarWidget {
  id: root
  moduleName: "__PLUGIN_ID__"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  readonly property string icpBin: "__ICP_BIN__"

  property bool popupOpen: false
  property bool signedIn: false
  property bool keyringLocked: false
  property bool needsLogin: false
  property bool syncing: false
  property int failureCount: 0
  property double lastSuccess: 0
  property double _nowTick: Date.now()
  property string lastError: ""
  property string _statusBuf: ""
  property bool _statusExited: false
  property bool _statusStreamDone: false
  property int _statusExitCode: -1

  function close() {
    popupOpen = false
  }

  function sanitizePlain(raw) {
    if (typeof raw !== "string") return ""
    return raw.replace(/[<>&"'`\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, 140)
  }

  function formatRelativeSync(ts, nowMs) {
    if (!ts || ts <= 0) return strings.t("label.never")
    var diff = Math.max(0, Math.floor(nowMs / 1000 - ts))
    if (diff < 60) return strings.t("label.justNow")
    if (diff < 3600) return strings.t("label.minutesAgo").arg(Commons.I18n.formatNumber(Math.floor(diff / 60)))
    if (diff < 86400) return strings.t("label.hoursAgo").arg(Commons.I18n.formatNumber(Math.floor(diff / 3600)))
    return strings.t("label.daysAgo").arg(Commons.I18n.formatNumber(Math.floor(diff / 86400)))
  }

  function markStatusUnavailable() {
    root.signedIn = false
    root.keyringLocked = false
    root.needsLogin = false
    root.lastSuccess = 0
    root.failureCount = Math.max(1, root.failureCount)
    root.lastError = strings.t("status.unavailable")
  }

  function _finalizeStatus() {
    if (!root._statusExited || !root._statusStreamDone) return
    var exitCode = root._statusExitCode
    var text = root._statusBuf || ""
    root._statusBuf = ""
    root._nowTick = Date.now()
    if (exitCode !== 0 || text.length === 0 || text.length > 16384) {
      root.markStatusUnavailable()
      return
    }
    try {
      var data = JSON.parse(text)
      if (!data || typeof data !== "object") {
        root.markStatusUnavailable()
        return
      }
      root.signedIn = data.signed_in === true
      root.keyringLocked = data.keyring_locked === true
      root.needsLogin = data.needs_login === true
      root.failureCount = typeof data.failures === "number" ? Math.max(0, Math.floor(data.failures)) : 0
      root.lastSuccess = typeof data.last_success === "number" && isFinite(data.last_success) ? data.last_success : 0
      root.lastError = root.sanitizePlain(typeof data.last_error === "string" ? data.last_error : "")
    } catch (e) {
      root.markStatusUnavailable()
    }
  }

  function refreshStatus() {
    root._nowTick = Date.now()
    if (!statusProc.running) {
      root._statusBuf = ""
      root._statusExited = false
      root._statusStreamDone = false
      root._statusExitCode = -1
      statusProc.running = true
    }
  }

  function openPasswordsTui() {
    root.popupOpen = false
    if (root.bar) root.bar.run("xdg-terminal-exec --app-id=TUI.float -e " + root.icpBin + " show")
  }

  function openLoginTui() {
    root.popupOpen = false
    if (root.bar) root.bar.run("xdg-terminal-exec --app-id=TUI.float -e " + root.icpBin + " login")
  }

  function triggerSync() {
    if (syncProc.running) return
    root.syncing = true
    syncProc.running = true
  }

  Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  Process {
    id: statusProc
    command: [root.icpBin, "status", "--json"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root._statusBuf = String(text || "")
        root._statusStreamDone = true
        root._finalizeStatus()
      }
    }
    onExited: function(exitCode) {
      root._statusExitCode = exitCode
      root._statusExited = true
      root._finalizeStatus()
    }
  }

  Process {
    id: syncProc
    command: [root.icpBin, "sync", "--background"]
    onExited: function(_exitCode) {
      root.syncing = false
      root.refreshStatus()
    }
  }

  Timer {
    interval: 300000
    running: true
    repeat: true
    triggeredOnStart: true
    onTriggered: root.refreshStatus()
  }

  readonly property bool alertState: root.needsLogin || root.keyringLocked || !root.signedIn || root.failureCount > 0

  readonly property string statusSummary: {
    if (root.syncing) return strings.t("status.syncing")
    if (root.keyringLocked) return strings.t("status.keyringLocked")
    if (root.needsLogin) return strings.t("status.needsLogin")
    if (!root.signedIn) return strings.t("status.signedOut")
    if (root.failureCount > 0) return strings.t("status.error")
    return strings.t("status.signedIn")
  }

  readonly property string barTooltip: {
    if (root.keyringLocked) return strings.t("tooltip.keyringLocked")
    if (root.needsLogin) return strings.t("tooltip.needsLogin")
    if (!root.signedIn) return strings.t("tooltip.signedOut")
    if (root.failureCount > 0) return strings.t("tooltip.error")
    return strings.t("tooltip.ok")
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    slotSize: Style.bar.statusSlot
    active: root.alertState
    tooltipText: root.barTooltip
    iconComponent: Component {
      Item {
        KeychainIcon {
          x: (parent.width - width) / 2
          y: (parent.height - height) / 2
          iconSize: button.iconSize
          color: button.active && button.useActiveColor ? button.activeColor : button.foreground
          opacity: root.syncing ? 0.55 : 1.0
        }
      }
    }
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) {
        root.openPasswordsTui()
      } else {
        root.popupOpen = !root.popupOpen
        if (root.popupOpen) root.refreshStatus()
      }
    }
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(280))
    contentHeight: popup.fittedContentHeight(column.implicitHeight)

    Column {
      id: column
      width: parent.width
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        text: strings.t("title")
        color: Commons.Color.popups.text
        font.family: Style.font.family
        font.pixelSize: Style.font.subtitle
        font.bold: true
      }

      Text {
        textFormat: Text.PlainText
        text: root.statusSummary
        color: root.alertState ? Commons.Color.accent : Commons.Color.popups.text
        font.family: Style.font.family
        font.pixelSize: Style.font.body
      }

      Text {
        textFormat: Text.PlainText
        text: strings.t("label.lastSync").arg(root.formatRelativeSync(root.lastSuccess, root._nowTick))
        color: Qt.darker(Commons.Color.popups.text, 1.25)
        font.family: Style.font.family
        font.pixelSize: Style.font.bodySmall
      }

      Text {
        visible: root.lastError.length > 0
        width: parent.width
        wrapMode: Text.Wrap
        textFormat: Text.PlainText
        text: root.lastError
        color: Commons.Color.accent
        font.family: Style.font.family
        font.pixelSize: Style.font.bodySmall
      }

      Row {
        spacing: Style.space(6)
        width: parent.width

        Button {
          text: strings.t("action.open")
          bordered: true
          focusable: true
          onClicked: root.openPasswordsTui()
        }

        Button {
          visible: root.signedIn && !root.needsLogin && !root.keyringLocked
          text: root.syncing ? strings.t("status.syncing") : strings.t("action.sync")
          bordered: true
          focusable: true
          onClicked: root.triggerSync()
        }

        Button {
          visible: !root.signedIn || root.needsLogin
          text: strings.t("action.login")
          bordered: true
          focusable: true
          onClicked: root.openLoginTui()
        }
      }
    }
  }
}
