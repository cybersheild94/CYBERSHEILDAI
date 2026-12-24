document.addEventListener('DOMContentLoaded',()=>{
 const form=document.querySelector('#scanForm'),input=document.querySelector('#urlInput');
 if(form&&input){form.addEventListener('submit',e=>{const v=input.value.trim();if(!v||v.length>2048){e.preventDefault();input.focus();alert('Enter a URL under 2,048 characters.');}})}
 const payload=document.querySelector('#analytics-data');
 if(payload&&window.Chart){const a=JSON.parse(payload.textContent);const cyan='#42e8d2',blue='#4d8dff',red='#ff647b',amber='#ffc56b';
  const t=document.getElementById('trendChart'); if(t)new Chart(t,{type:'line',data:{labels:a.days.map(x=>x.slice(5)),datasets:[{label:'Scans',data:a.daily,borderColor:cyan,backgroundColor:'rgba(66,232,210,.12)',fill:true,tension:.34,pointRadius:2}]},options:{plugins:{legend:{display:false}},scales:{x:{ticks:{color:'#8da1b7'},grid:{color:'#203247'}},y:{beginAtZero:true,ticks:{precision:0,color:'#8da1b7'},grid:{color:'#203247'}}}}});
  const v=document.getElementById('verdictChart'); if(v)new Chart(v,{type:'doughnut',data:{labels:a.verdict_labels,datasets:[{data:a.verdict_values,backgroundColor:[red,amber,cyan],borderColor:'#101a29',borderWidth:3}]},options:{plugins:{legend:{position:'bottom',labels:{color:'#b6c5d4',usePointStyle:true,padding:18}}}}});
 }
 document.querySelectorAll('.alert').forEach(x=>setTimeout(()=>x.classList.add('fade-out'),5000));
});
 // Dual login portal selector. The selected role is sent as login_role.
 const portalButtons = document.querySelectorAll('.portal-option');
 const roleField = document.getElementById('loginRole');
 if (portalButtons.length && roleField) {
   const title = document.getElementById('formTitle');
   const kicker = document.getElementById('formKicker');
   const submit = document.getElementById('submitLabel');
   const hint = document.getElementById('registerHint');
   const form = document.getElementById('dualLoginForm');
   portalButtons.forEach(button => button.addEventListener('click', () => {
     const role = button.dataset.role;
     roleField.value = role;
     portalButtons.forEach(item => {
       const selected = item === button;
       item.classList.toggle('active', selected);
       item.setAttribute('aria-selected', String(selected));
     });
     const admin = role === 'admin';
     form.classList.toggle('admin-mode', admin);
     title.textContent = admin ? 'Sign in to admin console' : 'Sign in to your account';
     kicker.textContent = admin ? 'ADMINISTRATOR PORTAL • CS / 00' : 'USER PORTAL • CS / 01';
     submit.textContent = admin ? 'Enter admin console' : 'Enter user console';
     hint.hidden = admin;
   }));
 }
