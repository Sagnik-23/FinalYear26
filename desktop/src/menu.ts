import { Menu, MenuItemConstructorOptions, app, dialog, shell } from "electron";
import { DESKTOP_CONFIG, isAllowedExternalUrl, resolveSafeRouteUrl } from "./config";

interface MenuHandlers {
  rendererOrigin: string;
  navigateTo: (url: string) => void;
  getWindow: () => Electron.BrowserWindow | null;
}

/**
 * Build native Windows menu bar (File, View, Help).
 * Reload and Developer Tools controls are enabled only in development (!app.isPackaged).
 */
export function buildApplicationMenu({ rendererOrigin, navigateTo, getWindow }: MenuHandlers): Menu {
  const isDev = !app.isPackaged;

  const safeNavigate = (routePath: string) => {
    const targetUrl = resolveSafeRouteUrl(rendererOrigin, routePath);
    navigateTo(targetUrl);
  };

  const viewSubmenu: MenuItemConstructorOptions[] = [
    ...(isDev
      ? ([
          { role: "reload" },
          { role: "forceReload" },
          { role: "toggleDevTools" },
          { type: "separator" },
        ] satisfies MenuItemConstructorOptions[])
      : []),
    { role: "resetZoom" },
    { role: "zoomIn" },
    { role: "zoomOut" },
    { type: "separator" },
    { role: "togglefullscreen" },
  ];

  const template: MenuItemConstructorOptions[] = [
    {
      label: "File",
      submenu: [
        {
          label: "Home",
          accelerator: "CmdOrCtrl+H",
          click: () => safeNavigate("/"),
        },
        {
          label: "Dashboard",
          accelerator: "CmdOrCtrl+1",
          click: () => safeNavigate("/dashboard"),
        },
        {
          label: "Protection & Monitoring",
          accelerator: "CmdOrCtrl+M",
          click: () => safeNavigate("/monitoring"),
        },
        {
          label: "Quarantine Vault",
          accelerator: "CmdOrCtrl+Q",
          click: () => safeNavigate("/quarantine"),
        },
        {
          label: "Local Scan",
          accelerator: "CmdOrCtrl+S",
          click: () => safeNavigate("/scan"),
        },
        {
          label: "Upload PE Sample",
          accelerator: "CmdOrCtrl+U",
          click: () => safeNavigate("/upload"),
        },
        { type: "separator" },
        { role: "quit", label: "Exit" },
      ],
    },
    {
      label: "View",
      submenu: viewSubmenu,
    },
    {
      label: "Help",
      submenu: [
        {
          label: "Project Repository",
          click: () => {
            if (isAllowedExternalUrl(DESKTOP_CONFIG.projectRepoUrl)) {
              void shell.openExternal(DESKTOP_CONFIG.projectRepoUrl);
            }
          },
        },
        { type: "separator" },
        {
          label: `About ${DESKTOP_CONFIG.appName}`,
          click: () => {
            const win = getWindow();
            const options: Electron.MessageBoxOptions = {
              type: "info",
              title: `About ${DESKTOP_CONFIG.appName}`,
              message: `${DESKTOP_CONFIG.appName} v${app.getVersion()}`,
              detail: [
                "Windows Static PE Malware Analysis Workstation",
                `Electron: ${process.versions.electron}`,
                `Chromium: ${process.versions.chrome}`,
                `Node.js: ${process.versions.node}`,
                `Mode: ${isDev ? "Development" : "Production"}`,
              ].join("\n"),
              buttons: ["OK"],
            };
            if (win) {
              void dialog.showMessageBox(win, options);
            } else {
              void dialog.showMessageBox(options);
            }
          },
        },
      ],
    },
  ];

  return Menu.buildFromTemplate(template);
}
