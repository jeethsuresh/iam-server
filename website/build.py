"""Render the project site using only the Python standard library."""
import argparse
import html
import json
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

def e(value):
    return html.escape(str(value), quote=True)

def link(label, url, cls=''):
    return f'<a href="{e(url)}" class="{e(cls)}">{e(label)}</a>'

def render(d):
    repo = d['repository']
    releases = repo + '/releases'
    store = d['store_url']
    chips = ''.join(f'<span>{e(p)}</span>' for p in d['platforms'])
    features = ''.join(f'<article class="feature"><h3>{e(title)}</h3><p>{e(body)}</p></article>' for title, body in d['features'])
    connections = ''.join(f'<tr><th scope="row">{e(name)}</th><td>{e(body)}</td></tr>' for name, body in d['connections'])
    icon = f'<img class="product-icon" src="./{e(d["icon_file"])}" alt="" width="150" height="150">' if d.get('icon_file') else f'<span class="wordmark" aria-hidden="true">{e(d["name"][:2])}</span>'
    cta = link('GitHub Releases', releases, 'button primary') + link(d['store_label'], store, 'button secondary')
    if d.get('live'):
        cta += link('Open web app', d['live'], 'text-link')
    role = d.get('pcr', 'none')
    role_names = {'none':'No provider declared', 'provider':'Protocol provider', 'sender-device':'Protocol consumer', 'sender-broadcast':'Protocol consumer', 'registry':'Registry & relay'}
    role_copy = {
        'none': 'This project does not currently declare or register a provider protocol in the Gravitas Protocol Capability Registry. The interfaces below describe its own integrations; they are not PCR capabilities.',
        'provider': 'Bazaar owns and publishes appstore version 1.0.0. Account sign-in registers the capability specification; the backend reconciles existing active devices. Gravitas relays authorized invocations to the provider.',
        'sender-device': 'Spacetime consumes appstore version 1.0.0 for invitation and event-update notifications. Its server discovers the recipient’s permitted capability and invokes push.send. It does not expose a calendar provider protocol to the PCR.',
        'sender-broadcast': 'River uses the appstore version 1.0.0 notification path. The Gravitas Matrix homeserver discovers subscriptions and invokes push.broadcast for River recipients; Bazaar owns device subscriptions. River does not declare a separate messaging provider protocol.',
        'registry': 'Gravitas hosts PCR v1: registration, immutable semver specifications, private per-user discovery and durable asynchronous multicast. It is the registry and relay, rather than the owner of the appstore provider protocol. Its Matrix notification worker also consumes appstore 1.0.0 push.broadcast.'
    }
    protocol_rows = ''
    spec = d.get('notification_spec')
    if spec:
        allowed = {'provider':['push.send','push.broadcast'],'sender-device':['push.send'],'sender-broadcast':['push.broadcast'],'registry':['push.broadcast']}[role]
        for cap in spec['capabilities']:
            if cap['id'] not in allowed:
                continue
            inputs = ', '.join(cap['input']['required'])
            permissions = ', '.join(cap['permissions'])
            protocol_rows += f'<tr><th scope="row"><code>{e(cap["id"])}</code></th><td><code>{e(inputs)}</code></td><td><code>{e(permissions)}</code></td></tr>'
    protocol_table = ''
    if protocol_rows:
        verb = 'Provides' if role == 'provider' else 'Consumes'
        protocol_table = f'''<div class="contract"><div class="contract-heading"><h3>{verb} <code>appstore / 1.0.0</code></h3>{link('Download specification', './appstore-1.0.0.json')}</div><div class="table-scroll"><table><caption class="sr-only">Appstore notification capabilities</caption><thead><tr><th scope="col">Capability</th><th scope="col">Required input fields</th><th scope="col">Required permissions</th></tr></thead><tbody>{protocol_rows}</tbody></table></div><p class="fine">Each capability accepts an object input. The asynchronous receipt contains <code>id</code> and <code>status: accepted</code>. Acceptance confirms a durable queue entry, not device display. Discovery requires <code>protocols.read</code>.</p></div>'''
    registry_table = ''
    if role == 'registry':
        endpoints = [
            ('PUT /app/v1/protocols/registry','Replace an app’s per-user registry using its app access token.'),
            ('PUT /protocols/v1/registry','Reconcile registrations using a trusted backend credential and live session proof.'),
            ('PUT /protocols/v1/registry/appstore','Register the delegated Store route using the configured owner’s backend credential and an originating app’s live session proof.'),
            ('GET /protocols/v1/specifications','Read permitted protocol versions and schemas.'),
            ('GET /protocols/v1/users/{subject}','Discover a user’s permitted subscribed capabilities.'),
            ('POST /protocols/v1/users/{subject}/invoke','Validate and durably accept an exact-version capability invocation.')]
        rows=''.join(f'<tr><th scope="row"><code>{e(path)}</code></th><td>{e(desc)}</td></tr>' for path,desc in endpoints)
        registry_table=f'<div class="table-scroll"><table><caption class="sr-only">PCR v1 endpoints</caption><tbody>{rows}</tbody></table></div>'
    sample = ''
    if spec:
        cap = 'push.send' if role in ['provider','sender-device'] else 'push.broadcast'
        payload = {'id':'example-request-id','protocol':'appstore','version':'1.0.0','capability':cap,'input':{'app':'spacetime' if cap == 'push.send' else 'river','payload':{}}}
        if cap == 'push.send': payload['input']['device'] = '0' * 64
        sample=f'<details><summary>Example invocation envelope</summary><p class="fine">Illustrative placeholders; submit to the recipient’s discovered Gravitas invocation endpoint with an authorized credential.</p><pre><code>{e(json.dumps(payload,indent=2))}</code></pre></details>'
    evidence = ''.join(link(path, repo + '/blob/' + d['source_revision'] + '/' + path, 'source-link') for path in d['evidence'])
    related = ''.join(link(item['name'], 'https://jeethsuresh.github.io/' + item['repo'] + '/', 'related-link') for item in d['related'])
    store_note = d.get('store_note') or ('Open the project’s Bazaar listing for available platforms, verified installers and release notes. Downloads may require Gravitas sign-in.' if d['store_listing'] else 'Browse the Gravitas app collection. This project has no dedicated listing configured in the current Bazaar catalog.')
    download_note = 'Open GitHub Releases for published packages, version notes and checksums where supplied. Available assets vary by project and release.'
    return f'''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="{e(d['description'])}">
  <meta name="theme-color" content="#101b24">
  <meta property="og:title" content="{e(d['name'])} · Gravitas">
  <meta property="og:description" content="{e(d['description'])}">
  <meta property="og:type" content="website">
  <meta property="og:url" content="{e(d['canonical'])}">
  <link rel="canonical" href="{e(d['canonical'])}">
  <link rel="stylesheet" href="./gravitas.css">
  <link rel="icon" href="./favicon.svg" type="image/svg+xml">
  <title>{e(d['name'])} · Gravitas</title>
</head>
<body style="--accent:{e(d['accent'])}">
<a class="skip" href="#main">Skip to content</a>
<header class="site-header wrap">
  <a class="brand" href="https://gravitas.cool"><span class="brand-mark" aria-hidden="true"></span>GRAVITAS</a>
  <nav aria-label="Page"><a href="#capabilities">Capabilities</a><a href="#protocols">Protocols</a><a href="#downloads">Get {e(d['name'])}</a></nav>
</header>
<main id="main">
  <section class="hero wrap" aria-labelledby="project-title">
    <div class="hero-copy"><p class="eyebrow">{e(d['category'])}</p><h1 id="project-title">{e(d['name'])}</h1><p class="headline">{e(d['headline'])}</p><p class="lede">{e(d['description'])}</p><div class="actions">{cta}</div></div>
    <div class="identity-panel"><div class="orbit orbit-one"></div><div class="orbit orbit-two"></div><div class="icon-stage">{icon}</div><p>{e(d['category'])}<span>Part of the Gravitas collection</span></p></div>
  </section>
  <div class="platform-band"><div class="wrap platforms"><span class="eyebrow">Available on</span><div>{chips}</div></div></div>
  <section id="capabilities" class="section wrap" aria-labelledby="capability-title">
    <div class="section-intro"><p class="eyebrow">What you can do</p><h2 id="capability-title">Built around<br>your everyday.</h2></div><div class="feature-grid">{features}</div>
  </section>
  <section class="note-section"><div class="wrap note"><span class="eyebrow">In practice</span><p>{e(d['note'])}</p></div></section>
  <section id="protocols" class="section wrap protocol-section" aria-labelledby="protocol-title">
    <div class="section-intro"><p class="eyebrow">For connected apps</p><h2 id="protocol-title">Protocols &<br>capabilities.</h2><p>How {e(d['name'])} connects to the rest of your setup.</p></div>
    <div class="protocol-content"><div class="registry-heading"><span class="tag">{e(role_names[role])}</span>{link('Integration manifest', './integration.json')}</div><h3>Protocol Capability Registry</h3><p>{e(role_copy[role])}</p>{registry_table}{protocol_table}{sample}<h3 class="connections-title">Project interfaces</h3><div class="table-scroll"><table><caption class="sr-only">Project interfaces and integrations</caption><tbody>{connections}</tbody></table></div><p class="fine">{link('Read the Gravitas PCR contract', 'https://github.com/jeethsuresh/iam-server/blob/main/docs/protocol-registry.md')} · {link('Authoritative appstore specification', 'https://github.com/jeethsuresh/appstore/blob/main/protocols/appstore/1.0.0.json')}</p></div>
  </section>
  <section id="downloads" class="download-section"><div class="wrap"><p class="eyebrow">Make it yours</p><h2>Get {e(d['name'])}.</h2><div class="download-grid"><article><h3>GitHub Releases</h3><p>{e(download_note)}</p>{link('View releases', releases, 'button primary')}</article><article><h3>Bazaar</h3><p>{e(store_note)}</p>{link(d['store_label'], store, 'button secondary')}</article></div>{link('Explore the repository', repo, 'text-link')}</div></section>
  <section class="section wrap sources" aria-labelledby="source-title"><div><p class="eyebrow">From the source</p><h2 id="source-title">Details you can inspect.</h2><p>Capabilities reviewed on {e(d['reviewed_on'])}, against repository revision <code>{e(d['source_revision'][:12])}</code>.</p></div><div class="source-list">{evidence}</div></section>
</main>
<footer class="wrap"><div><a class="brand" href="https://gravitas.cool">GRAVITAS</a><p>Explore more from the collection.</p></div><nav aria-label="Related projects">{related}</nav><p class="footer-meta">{e(d['name'])} · {link('Source', repo)} · {link('App collection', 'https://apps.gravitas.cool')}</p></footer>
</body>
</html>
'''

class LinkCheck(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids=set()
        self.urls=[]
        self.h1=0
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if 'id' in a:
            assert a['id'] not in self.ids, 'Duplicate id: '+a['id']
            self.ids.add(a['id'])
        if tag=='h1': self.h1+=1
        for attr in ['href','src']:
            if a.get(attr): self.urls.append(a[attr])

def validate(output,d):
    parser=LinkCheck()
    parser.feed(output)
    assert parser.h1==1, 'Expected a single project heading'
    for url in parser.urls:
        u=urlsplit(url)
        if u.scheme:
            assert u.scheme=='https' and u.netloc, 'External links must use HTTPS'
        elif u.path:
            target=(HERE/u.path).resolve()
            assert target.is_relative_to(HERE), 'Local link escapes the site'
            assert target.is_file(), 'Missing local asset: '+url
        elif u.fragment:
            assert u.fragment in parser.ids, 'Missing anchor: '+url
    assert d['canonical']==f'https://jeethsuresh.github.io/{d["slug"]}/'
    assert d['repository']+'/releases' in parser.urls
    assert d['store_url'] in parser.urls
    for source in d['evidence']:
        assert (ROOT/source).is_file(), 'Missing evidence: '+source
    if d.get('notification_spec'):
        spec=d['notification_spec']
        assert spec['protocol']=='appstore' and spec['version']=='1.0.0'
        assert json.loads((HERE/'appstore-1.0.0.json').read_text())==spec
        root_spec=ROOT/'protocols/appstore/1.0.0.json'
        if root_spec.exists():
            assert json.loads(root_spec.read_text())==spec, 'Update the documented protocol snapshot'

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    d=json.loads((HERE/'project.json').read_text())
    output=render(d)
    validate(output,d)
    target=HERE/'index.html'
    if args.check:
        assert target.read_text()==output, 'Site is stale; run python3 '+str(Path(__file__).relative_to(ROOT))
    else:
        target.write_text(output)
    print(d['name']+': site, evidence, protocol snapshot, local assets and navigation verified')

if __name__=='__main__': main()
