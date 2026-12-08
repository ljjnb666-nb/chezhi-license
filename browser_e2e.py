"""Browser smoke for local prototype. Requires Playwright and Chromium."""
import json, os, subprocess, tempfile, signal, sys
from pathlib import Path
from playwright.sync_api import sync_playwright
with tempfile.TemporaryDirectory() as d:
    # Real immutable draft files, isolated from the developer's home directory.
    home=Path(d)/'browser-home'
    home.mkdir(mode=0o700)
    release_root=home/'.chezhi-client-updates'
    release_root.mkdir(mode=0o700)
    for channel,count in (('stable',3),('internal',43)):
        for revision in range(1,count+1):
            draft={'Revision':revision,'Version':'1.2.3','Commit':'a'*40,
                   'Notes':'Isolated browser fixture','Policy':'recommended','RolloutPercent':25,
                   'Actor':'admin','SavedAt':'2026-01-01T08:00:00Z'}
            path=release_root/f'{channel}-draft-{revision:020d}.json'
            path.write_text(json.dumps(draft),encoding='utf-8')
            path.chmod(0o600)
    env=dict(os.environ,HOME=str(home),USERPROFILE=str(home),CHEZHI_WINDOWS_UPDATE_SCOPE='')
    p=subprocess.Popen([str(Path(sys.argv[1]).resolve()),d],stdout=subprocess.PIPE,text=True,env=env)
    try:
        lines=[p.stdout.readline() for _ in range(5)]
        url=lines[1].split('URL: ')[1].strip(); pw=lines[3].split('Password: ')[1].strip()
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(executable_path=os.environ.get('CHEZHI_CHROMIUM_PATH') or None, headless=True)
            context=browser.new_context(viewport={'width':1440,'height':900})
            page=context.new_page(); errors=[]; page.on('pageerror',lambda e:errors.append(str(e)))
            r=page.goto(url+'login',timeout=10000); assert r.status==200
            page.locator('#password').fill(pw);page.get_by_role('button',name='登录',exact=True).click();page.get_by_role('heading',name='概览',exact=True).wait_for();assert page.locator('.environment').inner_text()=='测试环境';
            page.locator('[data-status-ring][data-chart-state=empty]').wait_for()
            page.goto(url+'?view=issue')
            page.locator('#sale_ref').fill('汉'*27)
            assert page.locator('#sale_ref').evaluate('(el) => !el.checkValidity()')
            page.locator('#sale_ref').fill('汉'*26)
            assert page.locator('#sale_ref').evaluate('(el) => el.checkValidity()')
            page.locator('#quantity').fill('2');page.locator('#amount').fill('9.90');assert page.locator('#amount-total').inner_text()=='¥19.80'
            page.locator('#sale_ref').fill('browser-test');page.locator('[name=confirmed]').check();page.get_by_role('button',name='生成卡密',exact=True).click();page.locator('#issue-result').wait_for();assert len(page.locator('#issue-result textarea').input_value().split())==2
            print('PASS browser issue form and amount preview')
            page.goto(url+'?view=orders');assert page.get_by_text('browser-test',exact=True).count()==1;page.get_by_text('查看卡密',exact=True).click();
            assert page.locator('.status-shortcut').count()==6
            assert page.locator('button[value=batch-revoke]').is_disabled()
            page.locator('#select-all').check();assert page.locator('#selected-count').inner_text()=='已选 2 项（2 项未绑定，不可解绑）'
            assert page.locator('button[value=batch-unbind]').is_disabled()
            assert page.locator('tr[data-selected=yes]').count()==2
            page.locator('[name=confirm_batch]').check();page.locator('#clear-selection').click()
            assert not page.locator('[name=confirm_batch]').is_checked() and page.locator('button[value=batch-revoke]').is_disabled()
            page.locator('.status-shortcut').filter(has_text='未激活').click();assert page.locator('#exact-order strong').inner_text()=='browser-test'
            assert page.locator('#status').input_value()=='未激活'
            page.locator('.card-action-menu summary').first.click()
            page.get_by_role('button',name='吊销',exact=True).first.click();page.locator('#confirm-dialog').wait_for();page.locator('#confirm-cancel').click();assert page.get_by_text('未激活',exact=True).count()>=2
            page.get_by_role('button',name='吊销',exact=True).first.click();page.locator('#confirm-ok').click();page.get_by_text('操作完成',exact=True).wait_for();assert page.locator('tbody .pill.已吊销').count()==1
            print('PASS browser cancellation and confirmed revocation')
            page.goto(url+'?view=overview');assert page.locator('.trend-day').count()==7;assert not errors, errors
            ring=page.locator('[data-status-ring][data-chart-state=ready]')
            ring.wait_for()
            assert ring.get_attribute('data-total')=='2'
            assert ring.get_attribute('data-unused')=='1' and ring.get_attribute('data-revoked')=='1'
            gradient=ring.evaluate('(el) => getComputedStyle(el).backgroundImage')
            assert 'conic-gradient' in gradient and '50%' in gradient
            print('PASS overview chart: empty state and real issued/revoked counts')
            if len(sys.argv)>2: page.screenshot(path=sys.argv[2],full_page=True)
            page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= innerWidth');print('PASS overview mobile horizontal layout')
            for view in ('cards','orders','devices'):
                page.goto(url+'?view='+view);assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), view
                assert page.locator('.list-summary').count()==1
            print('PASS operational list navigation, selection reset and mobile layout')
            # The owner-only previews must be usable as pages, but cannot
            # submit credentials or trigger real device binding.
            for width in (320,390,768,1440):
                page.set_viewport_size({'width':width,'height':900})
                response=page.goto(url+'admin-preview/activate')
                assert response.status==200
                assert page.locator('form').count()==0
                assert page.locator('#key').is_disabled() and page.locator('#device').is_disabled()
                assert page.locator('img[alt="澈知科技"]').evaluate('(el) => el.complete && el.naturalWidth===128')
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), ('preview activate',width)
                page.get_by_role('link',name='查看套餐与购买说明',exact=False).click()
                assert page.url.endswith('/admin-preview/purchase')
                assert page.get_by_role('heading',name='选择适合你的授权期限。').is_visible()
                assert page.locator('img[alt="澈知科技"]').evaluate('(el) => el.complete && el.naturalWidth===128')
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), ('preview purchase',width)
                page.get_by_role('link',name='返回管理后台',exact=True).click()
                assert page.get_by_role('heading',name='概览',exact=True,level=1).is_visible()
            print('PASS owner user-service previews and return navigation at four widths')
            # A full-length order reference (often used as a note) must not
            # widen even the inner list or hide selection/actions.
            long_ref='R'*80
            page.goto(url+'?view=issue')
            page.locator('#sale_ref').fill(long_ref)
            page.locator('[name=confirmed]').check()
            page.get_by_role('button',name='生成卡密',exact=True).click()
            page.locator('#issue-result').wait_for()
            page.goto(url+'?view=cards&order_ref='+long_ref)
            for width in (320,390,768,1024,1120,1121,1280,1440):
                page.set_viewport_size({'width':width,'height':900})
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), page.evaluate("""() => ({
                    viewport: innerWidth, scroll: document.documentElement.scrollWidth,
                    overflow: [...document.querySelectorAll('main *')].map(el=>({el, r:el.getBoundingClientRect()})).filter(({r})=>r.width>0&&(r.right>innerWidth+1||r.left<-1)).slice(0,12).map(({el,r})=>({tag:el.tagName,cls:typeof el.className==='string'?el.className:'',left:r.left,right:r.right,width:r.width}))
                })""")
                row=page.locator('.card-list tbody tr')
                assert row.locator('.card-order-text').inner_text()==long_ref
                assert page.locator('.card-list').evaluate('(el) => el.scrollWidth <= el.clientWidth'), width
                assert row.locator('.card-order-text').evaluate('(el) => el.scrollWidth <= el.clientWidth'), width
                assert row.locator('time').count()==3 and row.locator('time').last.is_visible(), width
                menu=row.locator('.card-action-menu')
                if menu.evaluate('(el) => el.open'): menu.locator('summary').click()
                exact=page.locator('#exact-order strong')
                def check_exact_order():
                    assert exact.inner_text()==long_ref
                    assert exact.evaluate('(el) => el.scrollWidth <= el.clientWidth'), width
                    rect=exact.bounding_box()
                    assert rect and rect['x']>=0 and rect['x']+rect['width']<=width+1,(width,rect)
                check_exact_order()
                closed_height=row.bounding_box()['height']
                menu.locator('summary').click()
                revoke=row.get_by_role('button',name='吊销',exact=True)
                assert revoke.is_visible() and revoke.bounding_box()['x']>=0 and revoke.bounding_box()['x']+revoke.bounding_box()['width']<=width, width
                assert abs(row.bounding_box()['height']-closed_height)<=1, (width,closed_height,row.bounding_box())
                revoke.click(trial=True)
                check_exact_order()
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), page.evaluate("""() => ({
                    viewport: innerWidth, scroll: document.documentElement.scrollWidth,
                    overflow: [...document.querySelectorAll('main *')].map(el=>({el,r:el.getBoundingClientRect()})).filter(({r})=>r.width>0&&(r.right>innerWidth+1||r.left<-1)).slice(0,12).map(({el,r})=>({tag:el.tagName,cls:typeof el.className==='string'?el.className:'',left:r.left,right:r.right,width:r.width}))
                })""")
                menu.locator('summary').click()
                check_exact_order()
            page.set_viewport_size({'width':390,'height':844})
            page.locator('#select-all').check()
            assert page.locator('.card-list input[name=ids]').is_checked()
            page.locator('#clear-selection').click()
            assert not page.locator('.card-list input[name=ids]').is_checked()
            print('PASS cards: full 80-byte reference wraps, actions and dates visible, no inner or page horizontal scroll at eight widths')
            # Keep populated operational lists readable without an inner scroll.
            for view in ('orders','devices','audit','plans','members'):
                page.goto(url+'?view='+view)
                for width in (320,390,768,1024,1120,1121,1440):
                    page.set_viewport_size({'width':width,'height':900})
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), (view,width)
                    for listing in page.locator('.adaptive-list').all():
                        assert listing.evaluate('(el) => el.scrollWidth <= el.clientWidth'), (view,width)
                        for cell in listing.locator('tbody td:not(.empty)').all():
                            assert cell.evaluate('(el) => el.scrollWidth <= el.clientWidth'), (view,width)
                    if view=='orders':
                        row=page.locator('.adaptive-list tbody tr').filter(has_text=long_ref)
                        assert row.count()==1 and row.get_by_role('link',name='查看卡密').is_visible(), width
                        assert row.locator('td').first.inner_text().endswith(long_ref), width
            page.set_viewport_size({'width':390,'height':844})
            print('PASS shared operational list layout: orders, devices, audit, plans and members')
            # The approved visual migration keeps the existing server-rendered
            # routes and controls. Check real computed styles, not mock HTML.
            for view in ('overview','issue','cards','orders','devices','audit','plans','members','settings','backup','account'):
                page.goto(url+'?view='+view)
                for width in (320,390,768,1024,1120,1200,1440):
                    page.set_viewport_size({'width':width,'height':900})
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), (view,width)
                    assert page.locator('aside').evaluate('(el) => getComputedStyle(el).backgroundColor')=='rgb(255, 255, 255)', view
                    assert page.locator('main h1').is_visible(), (view,width)
                    assert page.locator('.brand-logo').evaluate('(el) => el.complete && el.naturalWidth===128 && el.naturalHeight===73'), (view,width)
                    assert page.locator('main').evaluate('(el) => el.scrollWidth <= el.clientWidth'), (view,width)
            page.set_viewport_size({'width':1440,'height':900})
            assert 90 <= page.locator('aside').bounding_box()['width'] <= 94
            assert page.evaluate("getComputedStyle(document.body).backgroundColor")=='rgb(244, 245, 247)'
            page.set_viewport_size({'width':390,'height':844})
            print('PASS approved visual theme, eleven real views and seven viewport widths')
            page.goto(url+'?view=members')
            page.locator('#members-list').wait_for(state='visible')
            page.locator('#members-add').wait_for(state='hidden')
            page.locator('[data-section-tabs] a[href="#members-add"]').click()
            page.locator('#members-add').wait_for(state='visible')
            page.locator('#members-list').wait_for(state='hidden')
            page.locator('#member-name').fill('preview_member')
            page.locator('[data-section-tabs] a[href="#members-all"]').click()
            assert page.locator('#members-add').is_visible() and page.locator('#members-list').is_visible()
            assert page.locator('#member-name').input_value()=='preview_member'
            page.locator('[data-section-tabs] a[href="#members-list"]').click()
            page.reload()
            assert page.locator('#members-list').is_visible() and not page.locator('#members-add').is_visible()
            page.goto(url+'?view=account#account-password')
            assert page.locator('#account-password').is_visible() and not page.locator('#account-info').is_visible()
            page.locator('[data-section-tabs] a[href="#account-info"]').click()
            assert page.locator('#account-info').is_visible() and not page.locator('#account-password').is_visible()
            page.locator('[data-section-tabs] a[href="#account-all"]').click()
            assert page.locator('#account-info').is_visible() and page.locator('#account-password').is_visible()
            assert not errors, errors
            print('PASS member and account tabs, direct link, reload and form retention')

            # Exercise real release files through the normal authenticated GET route.
            page.goto(url+'?view=client-releases')
            page.locator('#release-overview').wait_for(state='visible')
            page.locator('[data-section-tabs] a[href="#release-internal"]').click()
            internal=page.locator('#release-internal')
            internal.wait_for(state='visible')
            assert not page.locator('#release-stable').is_visible()
            table=internal.get_by_role('table',name='发布审核历史')
            assert table.locator('tbody tr').count()==20
            assert table.locator('tbody tr').first.locator('td').first.inner_text().endswith('43')
            internal.get_by_role('link',name='下一页',exact=True).click()
            internal.wait_for(state='visible')
            assert 'history=internal&page=2' in page.url
            assert table.locator('tbody tr').count()==20
            assert table.locator('tbody tr').first.locator('td').first.inner_text().endswith('23')
            internal.get_by_role('link',name='下一页',exact=True).click()
            assert 'history=internal&page=3' in page.url
            assert table.locator('tbody tr').count()==3
            assert not internal.get_by_role('link',name='下一页',exact=True).count()
            for width in (320,390,768,1024,1120,1440):
                page.set_viewport_size({'width':width,'height':900})
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), ('release',width)
                for listing in internal.locator('.adaptive-list').all():
                    assert listing.evaluate('(el) => el.scrollWidth <= el.clientWidth'), width
            print('PASS populated release history, 43 immutable revisions, channel isolation and responsive paging')

            # Use real account creation and independent authenticated browser
            # contexts, not presentation-only role fixtures. Never log credentials.
            for role in ('operator','viewer'):
                name='ui_'+role
                page.goto(url+'?view=members#members-add')
                page.locator('#member-name').fill(name)
                page.locator('#member-role').select_option(role)
                page.get_by_role('button',name='添加成员',exact=True).click()
                secret=page.get_by_label('成员登录凭据').input_value()
                assert len(secret)==64
                member_context=browser.new_context(viewport={'width':1440,'height':900})
                try:
                    member=member_context.new_page()
                    member.on('pageerror',lambda e:errors.append(str(e)))
                    member.goto(url+'login')
                    member.locator('#username').fill(name)
                    member.locator('#password').fill(secret)
                    member.get_by_role('button',name='登录',exact=True).click()
                    member.get_by_role('heading',name='概览',exact=True).wait_for()
                    assert member.get_by_text('查询卡密与授权状态',exact=True).count()==1
                    assert not member.get_by_text('查询、解绑和吊销',exact=True).count()
                    restricted=('members','backup','settings','audit','server','client-releases','lease-history')
                    for section in restricted:
                        assert member.locator(f'#admin-navigation a[href="/?view={section}"]').count()==0
                    for section in restricted:
                        assert member.goto(url+'?view='+section).status==403, (role,section)
                    if role=='viewer':
                        assert member.goto(url+'?view=issue').status==403
                    else:
                        assert member.goto(url+'?view=issue').status==200
                    for section in ('overview','cards','orders','devices','account'):
                        assert member.goto(url+'?view='+section).status==200
                        for width in (320,390,768,1121,1440):
                            member.set_viewport_size({'width':width,'height':900})
                            assert member.evaluate('document.documentElement.scrollWidth <= innerWidth'), (role,section,width)
                            if section=='cards':
                                assert not member.locator('.card-action-menu,#batch,#select-all').count()
                                assert member.locator('.card-list').evaluate('(el) => el.scrollWidth <= el.clientWidth')
                        if section=='account':
                            assert not member.locator('#account-password').count()
                    member.set_viewport_size({'width':390,'height':844})
                    toggle=member.locator('#mobile-nav-toggle')
                    toggle.wait_for(state='visible')
                    toggle.click()
                    assert toggle.get_attribute('aria-expanded')=='true'
                    assert member.locator('#admin-navigation').is_visible()
                    toggle.click()
                    assert not member.locator('#admin-navigation').is_visible()
                finally:
                    member_context.close()
                del secret
            assert not errors, errors
            print('PASS real operator/viewer sessions, denied routes, role-safe controls and mobile navigation')

            # With JavaScript disabled, native controls and all sections remain
            # available; the presentation layer must never become a permission gate.
            fallback=browser.new_context(java_script_enabled=False,storage_state=context.storage_state(),
                                         viewport={'width':390,'height':844})
            try:
                plain=fallback.new_page()
                assert plain.goto(url+'?view=members').status==200
                assert plain.locator('#members-list').is_visible() and plain.locator('#members-add').is_visible()
                assert plain.locator('#admin-navigation').is_visible()
                assert plain.goto(url+'?view=cards').status==200
                menu=plain.locator('.card-action-menu').first
                menu.locator('summary').click()
                assert menu.get_by_role('button',name='吊销',exact=True).is_visible()
            finally:
                fallback.close()
            print('PASS native no-JavaScript navigation and disclosure fallback')



            # Rendered Go template fixture, real embedded JS served by the local
            # application. No fixture signature is treated as a real grant.
            fixture=os.environ.get('CHEZHI_OFFLINE_BROWSER_FIXTURE')
            if fixture:
                from playwright.sync_api import expect
                from urllib.parse import parse_qs
                payload='a'*468
                chosen='b'*24
                submitted=[]
                def offline_route(route):
                    if route.request.method=='POST':
                        submitted.append(parse_qs(route.request.post_data or ''))
                        route.fulfill(status=200,content_type='text/plain',body='fixture preview')
                    else:
                        route.fulfill(status=200,content_type='text/html',body=Path(fixture).read_text(),
                                      headers={'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"})
                page.route('**/?view=offline-activation',offline_route)
                page.goto(url+'?view=offline-activation#card='+chosen)
                expect(page.locator('#card')).to_have_value(chosen)
                assert page.locator('#admin-navigation a[href="/?view=offline-activation"]').get_attribute('aria-current')=='page'
                assert page.locator('.brand-logo').evaluate('(el) => el.complete && el.naturalWidth===128 && el.naturalHeight===73')
                expect(page.locator('.oa-steps [aria-current=step]')).to_contain_text('导入申请')
                page.locator('#offline-file').set_input_files({'name':'device.czrequest','mimeType':'text/plain','buffer':payload.encode()})
                expect(page.locator('#request')).to_have_value(payload)
                page.locator('#offline-file').set_input_files({'name':'invalid.czrequest','mimeType':'text/plain','buffer':b'z'*468})
                expect(page.locator('#offline-file-status')).to_contain_text('无法读取')
                expect(page.locator('#request')).to_have_value('')
                page.locator('#offline-file').set_input_files({'name':'oversize.czrequest','mimeType':'text/plain','buffer':b'a'*1025})
                expect(page.locator('#offline-file-status')).to_contain_text('无法读取')
                expect(page.locator('#request')).to_have_value('')
                page.locator('#offline-file').set_input_files({'name':'device.czrequest','mimeType':'text/plain','buffer':payload.encode()})
                expect(page.locator('#request')).to_have_value(payload)
                for width in (320,390,768,1024,1440):
                    page.set_viewport_size({'width':width,'height':900})
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), width
                    assert page.locator('.oa-side').is_visible()
                    assert page.locator('#offline-preview-submit').is_visible()
                page.locator('#offline-preview-submit').click()
                assert len(submitted)==1 and submitted[0]['card_id']==[chosen] and submitted[0]['request']==[payload]
                assert set(submitted[0])=={'csrf','action','card_id','request'}
                assert not errors, errors
                print('PASS offline file import, card hint, invalid file rejection and scalar form')
            browser.close()
    finally:
        p.send_signal(signal.SIGINT);p.wait(timeout=7)
