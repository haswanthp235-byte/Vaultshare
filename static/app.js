let register = false, files = [], selected;
const size = n => n < 1024 ? n+' B' : n < 1048576 ? Math.ceil(n/1024)+' KiB' : (n/1048576).toFixed(2)+' MiB';
const date = n => new Date(n*1000).toLocaleString();
function add(parent,tag,text=''){
  const node=document.createElement(tag);
  node.textContent=text;
  parent.append(node);
  return node;
}
$('switch').onclick=()=>{
  register=!register;
  say('');
  $('title').textContent=$('enter').textContent=register?'Create account':'Sign in';
  $('switch').textContent=register?'Back to sign in':'Create an account';
  $('hint').textContent=register?'Get 10 MiB of private storage.':'Access your private vault.';
  $('pass').autocomplete=register?'new-password':'current-password';
};
onSubmit('login',async form=>{
  const data=fields(form);
  if(register) await api('register',data);
  await api('login',data);
  form.reset();
  await home();
});
async function home(){
  const m=await api('me');
  csrf=m.csrf;
  files=m.files;
  $('who').textContent=m.username;
  $('used').textContent=size($('meter').value=files.reduce((n,f)=>n+f.size,0))+' of 10 MiB';
  $('links').textContent='Active links · '+files.reduce((n,f)=>n+f.links,0);
  $('count').textContent='Files ('+files.length+')';
  $('events').replaceChildren();
  for(const e of m.events) add(add($('events'),'div',e.text),'time',date(e.at));
  if(!m.events.length) add($('events'),'p','Your file activity will appear here.');
  render();
  $('auth').hidden=true;
  $('home').hidden=$('account').hidden=false;
}
function render(){
  const box=$('files');
  box.replaceChildren();
  for(const f of files.filter(f=>f.name.toLowerCase().includes($('search').value.toLowerCase()))){
    const item=add(box,'div');
    item.className='file';
    const info=add(item,'div');
    add(info,'b',f.name);
    add(info,'time',size(f.size)+' · '+date(f.at)+' · Links: '+f.links);
    const actions=add(item,'div');
    const action=(name,fn)=>add(actions,'button',name).onclick=()=>run(fn);
    action('Download',async()=>{
      await save(await fetch('/api/files/'+f.id));
      await home();
    });
    action('Share',()=>{
      selected=f.id;
      $('filename').textContent=f.name;
      $('share').reset();
      $('share').hidden=false;
      $('ready').hidden=true;
      $('copy').textContent='Copy link';
      $('error').textContent='';
      $('modal').showModal();
    });
    if(f.links) action('Revoke links',async()=>{
      if(confirm('Disable all links for '+f.name+'?')){
        await api('revoke',{id:f.id}); await home(); say('Links revoked.');
      }
    });
    action('Delete',async()=>{
      if(confirm('Permanently delete '+f.name+' and all its links?')){
        await api('delete',{id:f.id}); await home(); say('File deleted.');
      }
    });
  }
  if(!box.children.length) add(box,'p',files.length?'No matching files.':'Your vault is empty. Upload your first file above.');
}
$('search').oninput=render;
$('refresh').onclick=()=>run(home);
$('out').onclick=()=>run(async()=>{await api('logout',{});location.reload()});
function upload(file){
  if(!file)return;
  run(async()=>{
    if(file.size>5242880)throw Error('Maximum file size is 5 MiB.');
    const data=new FormData();
    data.append('file',file);
    say('Uploading…');
    await api('upload',data); await home(); say('File encrypted and saved.');
  });
}
$('pick').onchange=e=>{upload(e.target.files[0]);e.target.value=''};
$('drop').ondragover=e=>{e.preventDefault();$('drop').classList.add('over')};
$('drop').ondragleave=()=>$('drop').classList.remove('over');
$('drop').ondrop=e=>{
  e.preventDefault();$('drop').classList.remove('over');
  if(e.dataTransfer.files.length!==1)return say('Drop one file at a time.');
  upload(e.dataTransfer.files[0]);
};
$('close').onclick=()=>$('modal').close();
$('modal').onclose=()=>{$('url').value='';$('share').reset()};
onSubmit('share',async form=>{
  const button=form.querySelector('button');
  button.disabled=true;
  try{
    const r=await api('share',{id:selected,...fields(form)});
    $('url').value=location.origin+'/#share='+r.token;
    form.reset();form.hidden=true;$('ready').hidden=false;
    $('error').textContent='';
    await home();
  }catch(e){$('error').textContent=e.message}
  finally{button.disabled=false}
});
$('copy').onclick=async()=>{
  $('url').select();
  try{await navigator.clipboard.writeText($('url').value);$('copy').textContent='Copied!'}
  catch{$('error').textContent='Press Ctrl+C to copy the selected link.'}
};
async function save(response){
  if(!response.ok)throw Error((await response.json()).error);
  const a=document.createElement('a');
  a.download=response.headers.get('Content-Disposition').split('filename=')[1].replaceAll('"','');
  a.href=URL.createObjectURL(await response.blob());a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),30000);
}
onSubmit('open',async form=>{
  const button=form.querySelector('button');
  button.disabled=true;
  try{
    await save(await fetch('/api/open-share',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...fields(form),token:location.hash.slice(7)})}));
    say('Download started.');form.reset();
  }finally{button.disabled=false}
});
window.onhashchange=()=>location.reload();
if(location.hash.startsWith('#share='))$('recipient').hidden=false;
else home().catch(()=>{$('auth').hidden=false});
