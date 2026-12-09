import { app, BrowserWindow } from 'electron';

const profileDir = process.env.RED_DOKEBI_BROWSER_PROFILE_DIR;
if (!profileDir) {
    throw new Error('RED_DOKEBI_BROWSER_PROFILE_DIR is required');
}

app.setName('Red Dokebi Browser Worker');
app.setPath('userData', profileDir);
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-component-update');

app.whenReady().then(async () => {
    const window = new BrowserWindow({
        show: false,
        webPreferences: {
            contextIsolation: true,
            nodeIntegration: false,
            sandbox: true,
            webSecurity: true,
            allowRunningInsecureContent: false,
            devTools: false,
        },
    });
    window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
    window.webContents.on('will-attach-webview', (event) => event.preventDefault());
    await window.loadURL('about:blank');
});

app.on('window-all-closed', () => app.quit());
