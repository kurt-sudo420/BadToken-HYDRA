// Trusted extension page. Neither tokens nor evidence are placed in a URL.
try {
 const id=new URLSearchParams(location.search).get('scan');
 if(!/^[a-f0-9]{32}$/.test(id||''))throw new Error('Invalid assessment identifier');
 const {token}=await chrome.storage.session.get('token');
 // Only the loopback ports listed in the manifest CSP are accepted.
 const requested=Number(new URLSearchParams(location.search).get('port'));
 const port=[8766,8767,8768,8769].includes(requested)?requested:8766;
 const response=await fetch('http://127.0.0.1:'+port+'/api/scans/'+id+'/view',{headers:{Authorization:'Bearer '+token}});
 if(!response.ok)throw new Error('Assessment unavailable. Reconnect HYDRA Live or check retention.');
 document.getElementById('hydra-data').textContent=JSON.stringify({mode:'report',view:await response.json()});
 if(!location.hash)location.hash='#/findings';
 await import('./dashboard-app.js');
} catch(error) { document.getElementById('root').textContent=String(error); }
