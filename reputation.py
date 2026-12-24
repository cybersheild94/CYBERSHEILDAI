"""Optional read-oriented URL reputation integrations.

VirusTotal lookups use existing URL reports only; the application does not submit
new URLs for scanning. Do not query sensitive/private URLs: API providers may
retain indicators and expose them to their communities under their terms.
"""
import os, base64, requests
from urllib.parse import urlparse
TIMEOUT=8

def _vt_lookup(url):
    key=os.getenv('VIRUSTOTAL_API_KEY','').strip()
    if not key: return {'source':'VirusTotal','configured':False,'status':'not_configured'}
    url_id=base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
    try:
        r=requests.get(f'https://www.virustotal.com/api/v3/urls/{url_id}',headers={'x-apikey':key,'accept':'application/json'},timeout=TIMEOUT)
        if r.status_code==404: return {'source':'VirusTotal','configured':True,'status':'no_existing_report','risk_score':None}
        if r.status_code==429: return {'source':'VirusTotal','configured':True,'status':'rate_limited','risk_score':None}
        r.raise_for_status()
        stats=r.json().get('data',{}).get('attributes',{}).get('last_analysis_stats',{})
        malicious=int(stats.get('malicious',0)); suspicious=int(stats.get('suspicious',0))
        harmless=int(stats.get('harmless',0)); undetected=int(stats.get('undetected',0))
        total=malicious+suspicious+harmless+undetected
        score=round(100*(malicious+suspicious)/max(1,total)) if total else None
        return {'source':'VirusTotal','configured':True,'status':'report_found','malicious':malicious,'suspicious':suspicious,
                'harmless':harmless,'undetected':undetected,'risk_score':score,'known_malicious':malicious>0}
    except requests.Timeout: return {'source':'VirusTotal','configured':True,'status':'timeout','risk_score':None}
    except requests.RequestException as e: return {'source':'VirusTotal','configured':True,'status':'api_error','detail':type(e).__name__,'risk_score':None}

def _urlhaus_lookup(url):
    key=os.getenv('URLHAUS_AUTH_KEY','').strip()
    if not key: return {'source':'URLhaus','configured':False,'status':'not_configured'}
    try:
        r=requests.post('https://urlhaus-api.abuse.ch/v1/url/',data={'url':url},headers={'Auth-Key':key},timeout=TIMEOUT)
        if r.status_code==429: return {'source':'URLhaus','configured':True,'status':'rate_limited'}
        r.raise_for_status(); data=r.json(); status=data.get('query_status','unknown')
        if status=='ok':
            return {'source':'URLhaus','configured':True,'status':'listed','known_malicious':True,'risk_score':100,
                    'threat':data.get('threat'),'date_added':data.get('date_added'),'url_status':data.get('url_status')}
        if status=='no_results': return {'source':'URLhaus','configured':True,'status':'no_match','known_malicious':False,'risk_score':None}
        return {'source':'URLhaus','configured':True,'status':status,'risk_score':None}
    except requests.Timeout: return {'source':'URLhaus','configured':True,'status':'timeout'}
    except requests.RequestException as e: return {'source':'URLhaus','configured':True,'status':'api_error','detail':type(e).__name__}

def check_reputation(url):
    results=[_vt_lookup(url),_urlhaus_lookup(url)]
    configured=[x for x in results if x.get('configured')]
    findings=[]; scores=[]; malicious=False
    for item in results:
        src=item['source']; status=item.get('status')
        if item.get('risk_score') is not None: scores.append(item['risk_score'])
        if item.get('known_malicious'):
            malicious=True
            if src=='URLhaus': findings.append('URLhaus has an exact URL match in its malware URL database.')
            else: findings.append(f"VirusTotal existing report: {item.get('malicious',0)} engines marked the URL malicious.")
        elif status in ('report_found',): findings.append(f"VirusTotal report: {item.get('suspicious',0)} suspicious and {item.get('harmless',0)} harmless engine verdicts.")
        elif status in ('no_match','no_existing_report'): findings.append(f'{src}: no matching known report was returned; this does not prove the URL is safe.')
        elif item.get('configured') and status not in ('not_configured',): findings.append(f'{src} lookup status: {status}.')
    risk=max(scores) if scores else None
    return {'status':'configured' if configured else 'not_configured','configured_sources':[x['source'] for x in configured],
            'known_malicious':malicious,'risk_score':risk,'findings':findings,'sources':results}
