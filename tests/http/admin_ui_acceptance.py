"""Pre-deployment UI matrix: isolated live local pages + production template fixtures.
Fixture mode intercepts GET navigation only and is not production runtime acceptance.
Screenshots never include real data, issued keys, passwords or login tokens.
"""
import json, os, signal, subprocess, sys, tempfile
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from playwright.sync_api import sync_playwright

binary, fixtures, output = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), Path(sys.argv[3])
output.mkdir(parents=True, exist_ok=True)
cloud = sys.argv[4:] == ["--cloud"]
assert not sys.argv[4:] or cloud
views = {
    'overview':'概览','issue':'人工发卡','cards':'卡密管理','orders':'订单管理',
    'devices':'设备管理','audit':'操作日志','plans':'套餐管理','members':'成员管理',
    'backup':'数据备份','account':'账户与安全','settings':'客服设置',
    'server':'服务器管理','client-releases':'客户端版本管理','lease-history':'授权租约记录',
    'offline-activation':'离线授权签发','purchase':'选择适合你的授权期限。','activate':'澈知科技',
}
widths = (1440, 768, 390, 320)
tab_widths = (1440, 390)
expected_tabs = {
    'overview': ('#overview-summary','#overview-trend'),
    'server': ('#ops-overview','#ops-device','#ops-services','#ops-network','#ops-external','#ops-events','#ops-backup','#ops-all'),
    'client-releases': ('#release-stable','#release-internal','#release-all'),
    'members': ('#members-list','#members-add','#members-all'),
    'backup': ('#backup-snapshot','#backup-export'),
    'account': ('#account-info','#account-password','#account-all'),
}
if cloud:
    # The U1 cloud page deliberately does not render mobile metric tabs.
    expected_tabs.pop('server')
    # V4 cloud edition titles the backup & export page accordingly.
    views['backup'] = '备份与导出'
    # V4 cloud account page shows only account info and password tabs.
    expected_tabs['account'] = ('#account-info','#account-password')
results = []
with tempfile.TemporaryDirectory() as tmp:
    env = {**os.environ, 'CHEZHI_MODE':'local', 'CHEZHI_STORAGE':'json', 'CHEZHI_LISTEN':'127.0.0.1:0'}
    p = subprocess.Popen([str(binary), tmp], stdout=subprocess.PIPE, text=True, env=env)
    try:
        lines = [p.stdout.readline() for _ in range(5)]
        url = lines[1].split('URL: ')[1].strip()
        password = lines[3].split('Password: ')[1].strip()
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page()
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            def inspect(mode, name, heading, target, width):
                page.set_viewport_size({'width':width,'height':900 if width>=768 else 844})
                response = page.goto(target, wait_until='load', timeout=10000)
                assert response.status == 200, (mode, name, response.status)
                page.get_by_role('heading', name=heading, exact=True, level=1).wait_for()
                layout = page.evaluate("""() => ({
                    width: innerWidth, scroll: document.documentElement.scrollWidth,
                    headings: document.querySelectorAll('h1').length,
                    duplicates: [...document.querySelectorAll('[id]')].map(x=>x.id).filter((id,i,a)=>a.indexOf(id)!==i),
                    brokenImages: [...document.images].filter(x=>!x.complete||x.naturalWidth===0).length
                })""")
                assert layout['scroll'] <= width + 1, (mode,name,width,layout)
                assert layout['headings']==1 and not layout['duplicates'] and not layout['brokenImages'], (mode,name,width,layout)
                if page.locator('.brand-logo').count():
                    assert page.locator('.brand-logo').evaluate('(el) => el.complete && el.naturalWidth===128 && el.naturalHeight===73'), (mode,name,width)
                    assert 'img-src data:' in response.headers.get('content-security-policy',''), (mode,name,width)
                if cloud and page.locator('#admin-navigation').count():
                    assert page.locator('body').get_attribute('data-workspace')=='cloud', (mode,name,width)
                    if name=='server':
                        assert page.locator('#cloud-ops-unavailable').is_visible()
                        assert page.locator('progress').count()==0
                        assert '未接入' in page.locator('body').inner_text()
                if cloud:
                    assert page.locator('html').get_attribute('lang')=='zh-CN', (mode,name,width)
                    visible=page.locator('body').inner_text()
                    for untranslated in ('CHEZHI LICENSE · 授权方案','CheZhi License · 软件授权验证',
                                         'method not allowed','authentication required','invalid form token',
                                         '北京时间','UTC+8'):
                        assert untranslated not in visible,(mode,name,width,untranslated)
                if not cloud:
                    assert page.locator('body[data-workspace="cloud"]').count()==0
                if mode=='production-template':
                    assert page.locator('.environment').count()==0
                    assert '测试环境 · 请勿用于正式客户交易' not in page.locator('body').inner_text()
                if width<=720 and page.locator('#admin-navigation').count():
                    toggle=page.locator('#mobile-nav-toggle')
                    assert toggle.is_visible() and toggle.get_attribute('aria-expanded')=='false'
                    toggle.click()
                    assert toggle.get_attribute('aria-expanded')=='true'
                    assert page.locator('#admin-navigation .nav-link').last.is_visible()
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 1')
                    toggle.click()
                    for cell in page.locator('.table-wrap td.empty').all():
                        if cell.is_visible():
                            rect=cell.bounding_box()
                            assert rect['x']>=-1 and rect['x']+rect['width']<=width+1,(name,width,rect)
                if name=='account':
                    if cloud and width<=720:
                        toggle=page.locator('#mobile-nav-toggle')
                        toggle.click()
                        assert page.get_by_role('link',name='账户与安全',exact=True).is_visible()
                        toggle.click()
                    else:
                        assert page.get_by_role('link',name='账户与安全',exact=True).is_visible()
                assert not errors, errors
                shot=None
                if width in (1440,390):
                    shot=f'{mode}-{name}-{width}.png'
                    page.screenshot(path=str(output/shot),full_page=True,animations='disabled')
                results.append({'mode':mode,'page':name,'width':width,'status':'PASS','screenshot':shot})
                print('PASS UI', mode, name, width, flush=True)
            try:
                for width in widths:
                    inspect('local','login','登录授权管理',url+'login',width)
                page.locator('#password').fill(password)
                page.get_by_role('button',name='登录',exact=True).click()
                page.get_by_role('heading',name='概览',exact=True).wait_for()
                for name,heading in views.items():
                    if name in ('lease-history','offline-activation'):
                        continue
                    target=url+name if name in ('purchase','activate') else url+'?view='+name
                    for width in widths:
                        inspect('local',name,heading,target,width)
                # Real HTML templates generated by Go tests, with the same actual
                # JS asset and CSP as the app. This is not a production deployment.
                def fixture_route(route):
                    if route.request.method!='GET':
                        route.abort()
                        return
                    name=route.request.url.split('ui-acceptance/')[-1]
                    if name not in views and not (cloud and name=='server-console'):
                        route.abort()
                        return
                    route.fulfill(status=200,content_type='text/html',
                        body=(fixtures/(name+'.html')).read_text(),
                        headers={'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"})
                page.route('**/ui-acceptance/*',fixture_route)
                for name,heading in views.items():
                    for width in widths:
                        inspect('production-template',name,heading,url+'ui-acceptance/'+name,width)

                if cloud:
                    for width in widths:
                        page.set_viewport_size({'width':width,'height':900})
                        page.goto(url+'ui-acceptance/server')
                        assert page.locator('#cloud-ops-console-disabled').is_visible()
                        assert page.locator('#cloud-ops-console-link').count()==0
                        page.goto(url+'ui-acceptance/server-console')
                        link=page.locator('#cloud-ops-console-link')
                        assert link.is_visible() and link.get_attribute('href')=='https://127.0.0.1:19090/'
                        assert link.get_attribute('target')=='_blank'
                        assert set(link.get_attribute('rel').split())=={'noopener','noreferrer'}
                        assert link.get_attribute('referrerpolicy')=='no-referrer'
                        assert page.locator('#cloud-advanced-ops iframe,#cloud-advanced-ops form').count()==0
                        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 1')
                        assert not errors,errors
                        shot=f'production-template-server-console-{width}.png'
                        if width in (1440,390):page.screenshot(path=str(output/shot),full_page=True,animations='disabled')
                        results.append({'mode':'production-template','page':'server-console','width':width,'status':'PASS','screenshot':shot if width in (1440,390) else None})
                        print('PASS U5 separate console link',width,flush=True)
                # Check every secondary tab against its rendered DOM, not just
                # navigation or the first screenshot. Preserve all-mode fallback.
                for name, expected_targets in expected_tabs.items():
                    for width in tab_widths:
                        page.set_viewport_size({'width':width,'height':900})
                        page.goto(url+'ui-acceptance/'+name)
                        assert page.locator('.brand-logo').evaluate('(el) => el.complete && el.naturalWidth===128 && el.naturalHeight===73'), (name,width)
                        links=page.locator('[data-section-tabs] a[href^="#"]')
                        targets=[a.get_attribute('href') for a in links.all()]
                        assert tuple(targets)==expected_targets,(name,width,targets,expected_targets)
                        for target in targets:
                            page.locator('[data-section-tabs] a[href="'+target+'"]').click()
                            if not target.endswith('-all'):
                                assert page.locator(target).is_visible(),(name,width,target)
                                for other in targets:
                                    if other!=target and not other.endswith('-all'):
                                        assert not page.locator(other).is_visible(),(name,width,target,other)
                            else:
                                for other in targets:
                                    if not other.endswith('-all'):
                                        assert page.locator(other).is_visible(),(name,width,other)
                            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 1'), (name,width,target)
                            shot=f'production-template-{name}-{target[1:]}-{width}.png'
                            page.screenshot(path=str(output/shot),full_page=True,animations='disabled')
                            results.append({'mode':'production-template','page':name+target,'width':width,'status':'PASS','screenshot':shot})
                            print('PASS secondary tab',name,target,width,flush=True)
                assert not errors,errors

                # Exercise real template links, not a front-end page-switching
                # mock. The browser uses pre-rendered Go projection fixtures;
                # PostgreSQL and authenticated HTTP are checked separately.
                lease_paths = {
                    ('automatic','1'): ('lease-auto-1',200),
                    ('automatic','2'): ('lease-auto-2',200),
                    ('automatic','3'): ('lease-auto-3',200),
                    ('admin','1'): ('lease-admin-1',200),
                }
                fail_lease = False
                def lease_route(route):
                    if route.request.method!='GET':
                        route.abort()
                        return
                    query=parse_qs(urlsplit(route.request.url).query)
                    key=(query.get('actor',[''])[0],query.get('page',['1'])[0])
                    if key not in lease_paths:
                        route.abort()
                        return
                    name,status=lease_paths[key]
                    if fail_lease:
                        name,status='lease-error',503
                    route.fulfill(status=status,content_type='text/html',
                        body=(fixtures/(name+'.html')).read_text(),
                        headers={'Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"})
                page.route('**/?view=lease-history*',lease_route)
                long_order='ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZAB'
                listing=page.get_by_role('region',name='租约签发记录')
                for width in (320,390,768,1024,1120,1121,1440):
                    page.set_viewport_size({'width':width,'height':900})
                    assert page.goto(url+'?view=lease-history&actor=automatic').status==200
                    assert listing.locator('tbody tr').count()==20
                    assert page.locator('.lease-sources a[aria-current=true]').inner_text()=='自动签发'
                    assert listing.locator('tbody tr').first.locator('td').nth(1).inner_text().endswith(long_order)
                    assert listing.evaluate('(el) => el.scrollWidth <= el.clientWidth'), ('lease',width)
                    for cell in listing.locator('tbody td').all():
                        assert cell.evaluate('(el) => el.scrollWidth <= el.clientWidth'), ('lease-cell',width)
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), ('lease',width)
                    page.get_by_role('link',name='下一页',exact=True).click()
                    assert 'actor=automatic&page=2' in page.url
                    assert listing.locator('tbody tr').count()==6
                    assert not page.get_by_role('link',name='下一页',exact=True).count()
                    assert page.get_by_role('link',name='刷新',exact=True).get_attribute('href').endswith('actor=automatic&page=2')
                    assert listing.evaluate('(el) => el.scrollWidth <= el.clientWidth'), ('lease-page2',width)
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), ('lease-page2',width)
                    if width in (390,1440):
                        page.screenshot(path=str(output/f'production-template-lease-populated-{width}.png'),full_page=True,animations='disabled')
                    page.get_by_role('link',name='上一页',exact=True).click()
                    assert listing.locator('tbody tr').count()==20
                    page.get_by_role('link',name='人工签发',exact=True).click()
                    assert 'actor=admin' in page.url and listing.locator('tbody tr').count()==2
                    assert not page.get_by_role('link',name='上一页',exact=True).count()
                    assert page.goto(url+'?view=lease-history&actor=automatic&page=3').status==200
                    assert page.get_by_text('本页暂无签发记录',exact=True).is_visible()
                    assert page.get_by_role('link',name='上一页',exact=True).is_visible()
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                    fail_lease=True
                    try:
                        assert page.goto(url+'?view=lease-history&actor=automatic&page=2').status==503
                        assert page.get_by_role('alert').is_visible()
                        assert listing.count()==0
                        assert page.get_by_role('link',name='刷新',exact=True).get_attribute('href').endswith('actor=automatic&page=2')
                        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                    finally:
                        fail_lease=False
                    assert not errors,errors
                    results.append({'mode':'production-template','page':'lease-populated-navigation','width':width,'status':'PASS','screenshot':f'production-template-lease-populated-{width}.png' if width in (390,1440) else None})
                    print('PASS populated lease paging and error state',width,flush=True)
                # Test the real rendered modal and same-origin POST shape using
                # a synthetic response. No real card is used or screenshotted.
                fixture_card='ABCDE-FGHJK-MNPQR-STVWX-YZ012'
                calls=[]
                response_status=200
                def reveal_fixture(route):
                    route.fulfill(status=200,content_type='text/html',
                        body=(fixtures/'reveal-owner.html').read_text(),
                        headers={'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"})
                def reveal_post(route):
                    assert route.request.method=='POST'
                    assert route.request.headers.get('accept')=='application/json'
                    form=parse_qs(route.request.post_data or '')
                    assert set(form)=={'csrf','card_id','confirmed'} and form['confirmed']==['yes']
                    calls.append(form['card_id'][0])
                    route.fulfill(status=response_status,content_type='application/json' if response_status==200 else 'text/plain',
                        body=json.dumps({'card':fixture_card}) if response_status==200 else 'unavailable',
                        headers={'Cache-Control':'no-store'})
                page.route('**/card-modal-fixture',reveal_fixture)
                page.route('**/?view=card-reveal',reveal_post)
                page.context.grant_permissions(['clipboard-read','clipboard-write'],origin=url.rstrip('/'))
                for width in (320,390,1440):
                    page.set_viewport_size({'width':width,'height':900})
                    page.goto(url+'card-modal-fixture')
                    assert fixture_card not in page.content()
                    assert not calls or len(calls)%2==0
                    menus=page.locator('.card-action-bar')
                    assert menus.count()==2
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), width
                    for bar in menus.all():
                        rect=bar.bounding_box()
                        assert rect and rect['x']>=0 and rect['x']+rect['width']<=width+1,(width,rect)
                    from playwright.sync_api import expect
                    prev_calls=len(calls)
                    if cloud:
                        menus.first.locator('.card-action-menu summary').click()
                    menus.first.get_by_role('button',name='查看完整卡密').click()
                    modal=page.locator('#card-reveal-dialog')
                    modal.wait_for(state='visible')
                    if cloud:
                        # V4 two-step audit confirmation: first click sends 0 POSTs.
                        assert len(calls)==prev_calls, calls
                        expect(page.locator('#card-reveal-confirm')).to_be_visible()
                        expect(page.locator('#card-reveal-value-wrap')).to_be_hidden()
                        page.locator('#card-reveal-confirm').click()
                    expect(page.locator('#card-reveal-value')).to_have_value(fixture_card)
                    assert len(calls)==prev_calls+1 and calls[-1]=='a'*24
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                    rect=modal.bounding_box()
                    assert rect['x']>=0 and rect['x']+rect['width']<=width+1
                    page.locator('#card-reveal-copy').click()
                    assert page.evaluate('navigator.clipboard.readText()')==fixture_card
                    page.evaluate("navigator.clipboard.writeText('')")
                    page.keyboard.press('Escape')
                    assert not modal.is_visible()
                    assert page.locator('#card-reveal-value').input_value()==''
                    if cloud:
                        for err_status, expected_text in (
                            (409, '该卡签发时未启用密封备份或无可用记录，无法恢复明文。'),
                            (403, '权限不足或登录已失效，请重新登录。'),
                            (503, '卡密查看服务暂不可用，请稍后重试。'),
                        ):
                            response_status=err_status
                            prev_calls=len(calls)
                            menus.last.locator('.card-action-menu summary').click()
                            menus.last.get_by_role('button',name='查看完整卡密').click()
                            modal.wait_for(state='visible')
                            assert len(calls)==prev_calls, calls
                            page.locator('#card-reveal-confirm').click()
                            expect(page.locator('#card-reveal-note')).to_have_text(expected_text)
                            assert len(calls)==prev_calls+1 and calls[-1]=='b'*24
                            assert fixture_card not in page.locator('#card-reveal-value').input_value()
                            assert page.locator('#card-reveal-copy').is_disabled()
                            page.locator('#card-reveal-close').click()
                            assert page.locator('#card-reveal-value').input_value()==''
                    else:
                        response_status=409
                        menus.last.get_by_role('button',name='查看完整卡密').click()
                        expect(page.locator('#card-reveal-note')).to_have_text('该卡密没有可恢复的完整记录。')
                        assert calls[-1]=='b'*24
                        assert page.locator('#card-reveal-copy').is_disabled()
                        page.locator('#card-reveal-close').click()
                        assert page.locator('#card-reveal-value').input_value()==''
                    response_status=200
                    assert not errors,errors
                    results.append({'mode':'isolated-template','page':'card-reveal-modal','width':width,'status':'PASS','screenshot':None})
                    print('PASS isolated card reveal modal and clipboard',width,flush=True)
            finally:
                (output/'matrix.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
                browser.close()
    finally:
        p.send_signal(signal.SIGINT)
        p.wait(timeout=7)
# Count the declared cloud-only cases separately; also require every exact
# case key so a missing width cannot be hidden by an unrelated extra result.
required_console={('production-template','server-console',width) for width in widths} if cloud else set()
actual_console={(r['mode'],r['page'],r['width']) for r in results if r['page']=='server-console'}
assert actual_console==required_console,(required_console-actual_console,actual_console-required_console)
expected_count=(1+len(views)-2+len(views))*len(widths)+7+3+sum(map(len,expected_tabs.values()))*len(tab_widths)+len(required_console)
actual_tabs={(r['page'],r['width']) for r in results if '#' in r['page']}
required_tabs={(name+target,width) for name,targets in expected_tabs.items() for target in targets for width in tab_widths}
assert actual_tabs==required_tabs,(required_tabs-actual_tabs,actual_tabs-required_tabs)
assert len(results)==expected_count,(len(results),expected_count)
assert len({(r['mode'],r['page'],r['width']) for r in results})==expected_count
assert all(r['status']=='PASS' for r in results)
print(f'PASS UI acceptance matrix {len(results)} checks')
