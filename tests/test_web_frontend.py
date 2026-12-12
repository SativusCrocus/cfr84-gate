from pathlib import Path
from fastapi.testclient import TestClient
from cfr84_gate.api import create_app

ROOT = Path(__file__).parent.parent

def client(tmp_path, **kwargs):
    return TestClient(create_app(database_url=f"sqlite:///{tmp_path / 'web.db'}", vault_dir=str(tmp_path / 'vault'), **kwargs))

def test_web_assets_and_security(tmp_path):
    c = client(tmp_path)
    for route in ('/', '/tools/backfill-scanner'):
        r = c.get(route)
        assert r.status_code == 200 and 'Portfolio overview' in r.text
        assert "script-src 'self'" in r.headers['content-security-policy']
    for asset in ('styles.css', 'app.js', 'sample.json', 'template.csv'):
        assert c.get('/static/' + asset).status_code == 200
    assert len(c.get('/static/sample.json').json()) == 12
    sample = c.post('/tools/backfill-scanner/sample')
    assert sample.status_code == 200 and len(sample.json()['stores']) == 12

def test_csv_upload_facility_isolation(tmp_path):
    c = client(tmp_path)
    data = (ROOT / 'fixtures/sample_supermarket_backfill.csv').read_bytes()
    r = c.post('/tools/backfill-scanner/upload', files={'files': ('sample.csv', data, 'text/csv')})
    assert r.status_code == 200, r.text
    stores = {s['facility_id']:s for s in r.json()['stores']}
    assert len(stores) == 3 and sum(s['invoices_scanned'] for s in stores.values()) == 5
    assert stores['store_01_ca_oakland']['chronic_leaker_circuits_125pct'] == ['s01_rack_a']
    assert stores['store_02_ca_fresno']['incomplete_invoices'][0]['invoice_number'] == 'CVH-3590'
    event = stores['store_05_tx_dallas']['evaluations'][1]
    assert event['annualizing']['leak_rate_pct'] == 48.67 and event['rolling_average']['leak_rate_pct'] == 8.0

def test_upload_limits_and_no_public_pdf(tmp_path):
    c = client(tmp_path, scanner_rate_limit_per_min=2, scanner_max_body_bytes=512)
    assert c.post('/tools/backfill-scanner/upload', files={'files': ('large.csv', b'x'*600)}).status_code == 413
    assert c.post('/tools/backfill-scanner/upload', files={'files': ('invoice.pdf', b'%PDF')}).status_code == 422
    assert c.post('/tools/backfill-scanner/upload', files={'files': ('invoice.csv', b'x')}).status_code == 429

def test_public_checkout_requires_auth(tmp_path):
    c = client(tmp_path)
    assert c.post('/billing/checkout-session', json={'site_quantity':12,'customer_email':'test@example.com'}).status_code == 401

def test_upload_rejects_conflicting_baselines(tmp_path):
    c = client(tmp_path)
    data = (ROOT/'fixtures/sample_supermarket_backfill.csv').read_text().splitlines()
    conflicting = '\n'.join([data[0],data[1],data[2].replace('55.0','56.0')])
    assert c.post('/tools/backfill-scanner/upload', files={'files': ('conflict.csv', conflicting)}).status_code == 422
