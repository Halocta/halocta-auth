// Browser regression for a local UI build. Session reports and identities are
// intercepted so expiry, clock skew and permission loss are deterministic.
const assert = require('node:assert/strict');
const { chromium } = require('playwright');

async function run() {
  const browser = await chromium.launch({executablePath: process.env.CHROMIUM_EXECUTABLE});
  const page = await browser.newPage({baseURL:process.argv[2], viewport:{width:1360,height:900}});
  page.setDefaultTimeout(6000);
  const errors = [], requests = [];
  page.on('pageerror', e=>errors.push(e.message));
  let identity = {role:'super_admin',permissions:['*']}, scenario='active';
  const shot = async name => {
    if (process.env.HALOCTA_UI_REVIEW_DIR) await page.screenshot({
      path:process.env.HALOCTA_UI_REVIEW_DIR+'/guest-'+name+'.png', animations:'disabled'});
  };
  function report() {
    const time = Date.now()-4*3600000;
    const at = n=>new Date(time+n).toISOString();
    const row = {site:'东区',node:'node-1',portal:'reception',device:'gw-1',nas:'192.0.2.1',
      mac:'00:ca:fe:01:23:45',ip:'192.0.2.59',ssid:'Office',visitor:'方语',company:'测试公司',
      method:'sponsor',approver:'Alex',source:'gateway',policy:'Visitors',endpoint_group:'Guest devices',
      started_at:at(-50000),expires_at:at(3600000),reported_at:at(-5000),remember_until:at(600000),
      resumed:true,raw_form:'FORM_PRIVATE_VALUE'};
    const second = {...row,mac:'00:ca:fe:01:23:49',ip:'192.0.2.63',visitor:'Jane',method:'self-register',
      approver:undefined,source:'cwa',resumed:false,remember_until:undefined};
    const rows = {
      active:[row,second,{...row,visitor:'Expired',expires_at:at(-1)},{...row,visitor:'Stale',reported_at:at(-50000)}],
      expiring:[{...row,expires_at:at(1600)}],stale:[{...row,reported_at:at(-44500)}],
      noNodes:null,empty:[],many:Array.from({length:26},(_,i)=>({...row,visitor:'Guest '+i,device:'GW'+i,nas:'gateway'+i})),
    };
    return {sessions:rows[scenario],reporting_nodes:scenario==='noNodes'?0:1,truncated:scenario==='many',server_time:at(0)};
  }
  const main = page.locator('main[data-page="active-sessions"]');
  const guest = main.getByRole('button',{name:'访客登记',exact:true});
  const route = '/#/active-sessions?view=guests';
  const dialog = page.getByRole('dialog');
  const record = main.getByRole('button',{name:'方语',exact:true});
  const search = main.getByRole('searchbox',{name:'搜索访客登记'});
  async function refresh(next) {
    scenario=next;
    await Promise.all([page.waitForResponse(res=>res.url().endsWith('/v1/sessions/guests')),
      main.getByRole('button',{name:'刷新',exact:true}).click()]);
  }
  try {
    await page.route('**/v1/**', async r=>{
      const path=new URL(r.request().url()).pathname;
      if (path==='/v1/me') return r.fulfill({json:{username:'review',...identity}});
      if (path==='/v1/sessions/guests') {
        requests.push(path);
        return scenario==='error' ? r.fulfill({status:403,json:{error:'denied'}}) : r.fulfill({json:report()});
      }
      if (path==='/v1/alerts') return r.fulfill({json:{alerts:[]}});
      if (path==='/v1/sessions') return r.fulfill({json:{sessions:[]}});
      return r.fulfill({json:{}});
    });
    await page.goto('/#/active-sessions?protocol=radius');
    await main.getByRole('navigation',{name:'协议'}).getByRole('button',{name:/^RADIUS /,pressed:true}).waitFor();
    assert.equal(requests.length,0);
    await guest.click();
    await record.waitFor();
    assert.equal(await main.locator('tbody tr').count(),2);
    assert.equal(await main.getByRole('button',{name:'导出'}).count(),0);
    assert.equal(await main.getByText('FORM_PRIVATE_VALUE').count(),0);
    await shot('desktop');
    for (const value of ['方语','00ca.fe01.2345','192.0.2.59','alex']) {
      await search.fill(value);
      await record.waitFor();
      assert.equal(await main.locator('tbody tr').count(),1);
    }
    assert.ok(!page.url().includes('alex'));
    await search.fill('missing');
    await main.getByRole('button',{name:'清除搜索'}).click();
    await page.setViewportSize({width:390,height:844});
    await shot('mobile');
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
    await record.click();
    await dialog.getByText('Alex',{exact:true}).waitFor();
    await dialog.getByText('Guest devices',{exact:true}).waitFor();
    assert.ok(!(await dialog.innerText()).includes('FORM_PRIVATE_VALUE'));
    await shot('detail');
    await page.keyboard.press('Escape');
    await dialog.waitFor({state:'hidden'});
    await refresh('expiring');
    await record.click();
    await dialog.waitFor();
    await dialog.waitFor({state:'hidden'});
    await main.getByText('暂无有效的访客登记').waitFor();
    await refresh('stale');
    await record.waitFor();
    await record.waitFor({state:'hidden'});
    await refresh('noNodes');
    await main.getByText('暂无节点上报').waitFor();
    await refresh('many');
    await main.getByText(/节点上报的记录超过/).waitFor();
    await main.getByRole('button',{name:'下一页'}).click();
    await main.getByText('Guest 25',{exact:true}).waitFor();
    await refresh('error');
    await main.getByRole('alert').waitFor();
    assert.equal(await main.locator('tbody tr').count(),0);
    scenario='active';
    await main.getByRole('button',{name:'重试'}).click();
    await record.waitFor();
    await main.getByRole('button',{name:'RADIUS / TACACS+',exact:true}).click();
    await main.getByRole('navigation',{name:'协议'}).waitFor();
    await page.setViewportSize({width:1360,height:900});
    for (const [role,permissions] of [
      ['auditor',['active-sessions.view','portal.view']],
      ['custom_review',['active-sessions.view','portal.view']],
      ['custom_review',['portal.view','portal.grants']],
    ]) {
      identity={role,permissions};
      const before=requests.length;
      await page.reload();
      await main.waitFor();
      assert.equal(await guest.count(),0);
      await page.goto(route);
      await main.getByRole('heading',{name:'无权访问此页面'}).waitFor();
      assert.equal(requests.length,before);
      await page.goto('/#/active-sessions');
    }
    identity={role:'custom_review',permissions:['active-sessions.view','portal.view','portal.grants']};
    await page.evaluate(()=>localStorage.setItem('lang','en'));
    await page.reload();
    await main.getByRole('button',{name:'Guest registrations'}).click();
    await main.getByRole('searchbox',{name:'Search guest registrations'}).fill('Alex');
    await record.waitFor();
    await shot('english');
    assert.deepEqual(errors,[]);
    console.log('PASS guest reports, search, detail, expiry, clock skew, paging, mobile, refresh, errors and role gates');
  } finally { await browser.close(); }
}
run().catch(e=>{console.error(e);process.exitCode=1});
