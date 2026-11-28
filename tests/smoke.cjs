const {app,BrowserWindow,ipcMain}=require('electron');
const fs=require('fs'),path=require('path');
app.whenReady().then(async()=>{
 fs.writeFileSync('qa-console.log','');
 const w=new BrowserWindow({width:1180,height:760,show:true,webPreferences:{contextIsolation:true,backgroundThrottling:false}});
 w.webContents.on('console-message',(_e,_level,message)=>fs.appendFileSync('qa-console.log',message+'\n'));
 w.webContents.on('render-process-gone',(_e,details)=>fs.appendFileSync('qa-console.log',JSON.stringify(details)+'\n'));
 await w.loadFile(path.join(__dirname,'..','renderer/index.html'));
 await new Promise(r=>setTimeout(r,400));
 fs.mkdirSync(path.join(__dirname,'..','qa'),{recursive:true});
 const result=await w.webContents.executeJavaScript(`({profiles:document.querySelectorAll('.profile').length, title:document.querySelector('#heroTitle').textContent, overflow:document.documentElement.scrollWidth>innerWidth})`);
 fs.writeFileSync('qa/result.json',JSON.stringify(result));
 await w.webContents.executeJavaScript(`document.querySelector('#quickProfile').value='3';document.querySelector('#quickProfile').dispatchEvent(new Event('change'));document.querySelector('#connectionMode').value='tun';document.querySelector('#connectionMode').dispatchEvent(new Event('change'));`);
 for(const theme of ['dark','light']){
  await w.webContents.executeJavaScript(`document.documentElement.dataset.theme='${theme}'`);
  await new Promise(r=>setTimeout(r,800));
  fs.writeFileSync('qa/'+theme+'-styles.json', await w.webContents.executeJavaScript(`JSON.stringify({panel:getComputedStyle(document.documentElement).getPropertyValue('--panel'),button:getComputedStyle(document.querySelector('#powerBtn')).backgroundColor})`));
  fs.writeFileSync(path.join(__dirname,'..','qa',theme+'.png'),(await w.webContents.capturePage()).toPNG());
 }
 await w.webContents.executeJavaScript(`document.querySelector('[data-nav="split"]').click();document.querySelector('[data-mode="advanced"]').click()`);
 await new Promise(r=>setTimeout(r,100));
 await w.webContents.executeJavaScript(`document.querySelector('#routeLan').click()`);
 await new Promise(r=>setTimeout(r,100));
 await w.webContents.executeJavaScript(`document.querySelector('#routeValue').value='example.com';document.querySelector('#routeAction').value='proxy';document.querySelector('#routeSave').click()`);
 await new Promise(r=>setTimeout(r,100));
 await w.webContents.executeJavaScript(`document.querySelector('#routeType').value='port';document.querySelector('#routeType').dispatchEvent(new Event('change'));document.querySelector('#routeValue').value='443';document.querySelector('#routeAction').value='block';document.querySelector('#routeNetwork').value='udp';document.querySelector('#routeSave').click()`);
 await new Promise(r=>setTimeout(r,100));
 await w.webContents.executeJavaScript(`document.querySelector('[data-route-move="2"][data-delta="-1"]').click()`);
 await new Promise(r=>setTimeout(r,100));
 fs.writeFileSync('qa/routing-ui.json', await w.webContents.executeJavaScript(`JSON.stringify({rules:document.querySelectorAll('.route-rule').length,second:document.querySelectorAll('.route-rule__text strong')[1].textContent})`));
 await w.webContents.executeJavaScript(`document.querySelector('[data-page="split"]').scrollTop=0`);
 for (const page of ['split','help','profiles']) {
  await w.webContents.executeJavaScript(`document.querySelector('[data-nav="${page}"]').click()`);
  await new Promise(r=>setTimeout(r,350));
  fs.writeFileSync(path.join(__dirname,'..','qa',page+'.png'),(await w.webContents.capturePage()).toPNG());
 }
 await w.webContents.executeJavaScript(`document.documentElement.dataset.theme='dark';document.querySelector('[data-nav="split"]').click();document.querySelector('#routeEditorTitle').scrollIntoView({block:'start'})`);
 await new Promise(r=>setTimeout(r,400));
 fs.writeFileSync(path.join(__dirname,'..','qa','routing-editor.png'),(await w.webContents.capturePage()).toPNG());
 await w.webContents.executeJavaScript(`document.querySelector('[data-nav="settings"]').click()`);
 await new Promise(r=>setTimeout(r,350));
 fs.writeFileSync(path.join(__dirname,'..','qa','settings.png'),(await w.webContents.capturePage()).toPNG());
 await w.webContents.executeJavaScript(`document.querySelector('#serviceStatus').scrollIntoView({block:'center'});`);
 await new Promise(r=>setTimeout(r,300));
 fs.writeFileSync(path.join(__dirname,'..','qa','service.png'),(await w.webContents.capturePage()).toPNG());
 await w.webContents.executeJavaScript(`(async()=>{L.subscriptions={list:async()=>[{id:'preview-sub',name:'My servers',host:'provider.example',count:12,intervalHours:12,lastUpdated:Date.now(),userInfo:{upload:1073741824,download:8589934592,total:107374182400}}]};document.querySelector('[data-nav="profiles"]').click();await loadSubscriptions();})()`);
 await new Promise(r=>setTimeout(r,350));
 fs.writeFileSync(path.join(__dirname,'..','qa','subscriptions.png'),(await w.webContents.capturePage()).toPNG());
 await w.webContents.executeJavaScript(`document.querySelector('#addSubscription').click()`);
 await new Promise(r=>setTimeout(r,250));
 fs.writeFileSync(path.join(__dirname,'..','qa','subscription-form.png'),(await w.webContents.capturePage()).toPNG());
 await w.webContents.executeJavaScript(`document.querySelector('#subscriptionCancel').click();document.querySelector('#addManual').click();document.querySelector('#pasteSave').click()`);
 fs.writeFileSync('qa/modal.txt',await w.webContents.executeJavaScript(`document.querySelector('#pasteError').textContent`));
 await w.webContents.executeJavaScript(`document.querySelector('#pasteCancel').click();L.profiles.get=async id=>({id,name:'Tokyo',protocol:'vless',raw:'vless://00000000-0000-0000-0000-000000000001@jp.example.io:443?security=tls#Tokyo'});document.querySelector('[data-edit="3"]').click();`);
 await new Promise(r=>setTimeout(r,300));
 fs.writeFileSync(path.join(__dirname,'..','qa','profile-editor.png'),(await w.webContents.capturePage()).toPNG());
 w.destroy();app.quit();
}).catch(e=>{console.error(e);app.exit(1)});

