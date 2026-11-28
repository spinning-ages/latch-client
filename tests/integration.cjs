const {app,BrowserWindow}=require('electron');const fs=require('fs'),os=require('os'),path=require('path');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'latch-integration-'));app.setPath('userData',dir);
require('../electron/main');
app.whenReady().then(async()=>{
 try{
  let w;for(let i=0;i<100;i++){w=BrowserWindow.getAllWindows()[0];if(w&&!w.webContents.isLoading())break;await new Promise(r=>setTimeout(r,100));}
  if(!w)throw new Error('Window did not open');await new Promise(r=>setTimeout(r,500));
  const result=await w.webContents.executeJavaScript(`(async()=>{
    const status=await window.latch.status();
    const p=await window.latch.profiles.addUri('vless://00000000-0000-0000-0000-000000000001@example.invalid:443?security=tls#Test','Test profile');
    if(p.name!=='Test profile')throw new Error('Name not preserved');
    await window.latch.settings.update({theme:'light',connectionMode:'tun',localPort:19080,retryDelay:5,retryLimit:3,startupProfileId:p.id,autoConnect:true,startMinimized:true});
    const preferences = await window.latch.settings.get();
    if (preferences.connectionMode !== 'tun' || !preferences.autoConnect || preferences.retryLimit !== 3) throw new Error('Connection preferences not saved');
    let elevationGuarded = false;
    if (!status.elevated) { try { await window.latch.vpn.connect(p.id); } catch { elevationGuarded = true; } if (!elevationGuarded) throw new Error('TUN attempted without elevation'); }
    if((await window.latch.settings.get()).theme!=='light')throw new Error('Theme not saved');
    await window.latch.split.update({mode:'exclude',ips:['192.168.1.0/24']});
    let invalidRejected=false;try{await window.latch.profiles.addText('Bad','garbage')}catch{invalidRejected=true}
    if(!invalidRejected)throw new Error('Invalid config accepted');
    await window.latch.profiles.remove(p.id);
    return {engines:status.backends,profiles:(await window.latch.profiles.list()).length,theme:(await window.latch.settings.get()).theme,invalidRejected,elevationGuarded,preferencesSaved:preferences.autoConnect&&preferences.connectionMode==='tun'};
  })()`);
  fs.writeFileSync(path.join(__dirname,'..','qa/integration.json'),JSON.stringify(result,null,2));
 }catch(e){fs.writeFileSync(path.join(__dirname,'..','qa/integration-error.txt'),e.stack);process.exitCode=1;}
 finally{app.quit();}
});
// Temporary Electron data is retained for diagnostics; Chromium may still hold files at quit.
