"""URL-only feature extraction and scikit-learn inference helpers."""
import os, re, math, ipaddress, json
from collections import Counter
from urllib.parse import urlparse, unquote
import joblib

BASE_DIR=os.path.dirname(os.path.abspath(__file__))
MODEL_PATH=os.path.join(BASE_DIR,'models','phishing_url_model.joblib')
MODEL=None
MODEL_ERROR=None

SUSPICIOUS_TERMS={'login','verify','verification','secure','account','update','password','wallet','confirm','support','billing','signin','banking','authenticate','recover','unlock','gift','prize','free','claim'}

FEATURE_NAMES=['url_length','hostname_length','path_length','query_length','fragment_length','dot_count','hyphen_count','at_count','digit_count','letter_count','special_count','subdomain_count','https_flag','ip_host_flag','punycode_flag','percent_encoded_count','double_slash_path_flag','suspicious_token_count','suspicious_token_flag','hostname_entropy','path_depth','port_flag','numeric_ratio','domain_label_count']

def _entropy(s):
    if not s: return 0.0
    counts=Counter(s); n=len(s)
    return -sum((v/n)*math.log2(v/n) for v in counts.values())

def extract_features(url):
    raw=str(url or '').strip()
    candidate=raw if '://' in raw else 'http://'+raw
    p=urlparse(candidate)
    host=(p.hostname or '').lower()
    path=unquote(p.path or '')
    text=raw.lower()
    try: ip_flag=int(bool(host) and isinstance(ipaddress.ip_address(host),ipaddress._BaseAddress))
    except Exception: ip_flag=0
    labels=[x for x in host.split('.') if x]
    tokens=re.findall(r'[a-z0-9]+',text)
    suspicious=sum(1 for t in tokens if t in SUSPICIOUS_TERMS)
    letters=sum(c.isalpha() for c in raw); digits=sum(c.isdigit() for c in raw)
    special=sum(not c.isalnum() for c in raw)
    try: port_flag=int(p.port is not None and p.port not in (80,443))
    except ValueError: port_flag=1
    return {
      'url_length':len(raw),'hostname_length':len(host),'path_length':len(path),'query_length':len(p.query),
      'fragment_length':len(p.fragment),'dot_count':raw.count('.'),'hyphen_count':raw.count('-'),
      'at_count':raw.count('@'),'digit_count':digits,'letter_count':letters,'special_count':special,
      'subdomain_count':max(0,len(labels)-2),'https_flag':int(p.scheme.lower()=='https'),
      'ip_host_flag':ip_flag,'punycode_flag':int('xn--' in host),'percent_encoded_count':raw.count('%'),
      'double_slash_path_flag':int('//' in path),'suspicious_token_count':suspicious,
      'suspicious_token_flag':int(suspicious>0),'hostname_entropy':round(_entropy(host),5),
      'path_depth':len([x for x in path.split('/') if x]),'port_flag':port_flag,
      'numeric_ratio':round(digits/max(1,len(raw)),5),'domain_label_count':len(labels)
    }

def heuristic_analysis(url):
    f=extract_features(url); score=0; reasons=[]
    rules=[('ip_host_flag',25,'The hostname is a raw IP address.'),('https_flag',0,'The URL does not use HTTPS.'),
      ('at_count',25,'The URL contains an @ sign, which can obscure the destination.'),
      ('hostname_length',10,'The hostname is unusually long.'),('hyphen_count',8,'The URL contains multiple hyphens.'),
      ('subdomain_count',8,'The URL contains several subdomain labels.'),('path_length',8,'The URL path is unusually long.'),
      ('punycode_flag',15,'The hostname contains punycode encoding.'),('suspicious_token_flag',15,'The URL contains credential, account, or urgency-related terms.'),
      ('port_flag',8,'The URL uses a non-standard port.')]
    for key,pts,reason in rules:
        active=False
        if key=='https_flag': active=f[key]==0; pts=10
        elif key=='hostname_length': active=f[key]>35
        elif key=='hyphen_count': active=f[key]>=3
        elif key=='subdomain_count': active=f[key]>=3
        elif key=='path_length': active=f[key]>80
        else: active=bool(f[key])
        if active: score+=pts; reasons.append(reason)
    score=min(100,score)
    if not reasons: reasons=['No configured high-risk URL-structure heuristic was triggered.']
    return {'score':score,'reasons':reasons,'features':f}

def _load_model():
    global MODEL,MODEL_ERROR
    if MODEL is not None: return MODEL
    if MODEL_ERROR and not os.path.exists(MODEL_PATH): return None
    if MODEL_ERROR and os.path.exists(MODEL_PATH): MODEL_ERROR=None
    if not os.path.exists(MODEL_PATH):
        MODEL_ERROR='Model artifact not found. Run: python train_model.py --fetch-uci'
        return None
    try:
        artifact=joblib.load(MODEL_PATH)
        if isinstance(artifact,dict) and 'model' in artifact: MODEL=artifact
        else: MODEL={'model':artifact,'feature_names':FEATURE_NAMES,'version':'legacy'}
        return MODEL
    except Exception as e:
        MODEL_ERROR=f'Model could not be loaded: {type(e).__name__}'
        return None

def predict_phishing(url):
    artifact=_load_model()
    if not artifact: return {'available':False,'reason':MODEL_ERROR}
    try:
        import pandas as pd
        row=extract_features(url)
        x=pd.DataFrame([[row[n] for n in FEATURE_NAMES]],columns=FEATURE_NAMES)
        model=artifact['model']
        proba=model.predict_proba(x)[0]
        classes=list(model.classes_)
        phishing_index=classes.index(1)
        return {'available':True,'probability':float(proba[phishing_index]),'model_version':artifact.get('version','trained-model')}
    except Exception as e:
        return {'available':False,'reason':f'Inference unavailable: {type(e).__name__}'}
