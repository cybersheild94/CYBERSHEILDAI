import os, json, sqlite3, secrets
from datetime import datetime, timezone, timedelta
from functools import wraps
from urllib.parse import urlparse
from collections import Counter
from contextlib import contextmanager
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from ml_features import extract_features, heuristic_analysis, predict_phishing
from services.reputation import check_reputation

load_dotenv()
BASE_DIR=os.path.dirname(os.path.abspath(__file__))
DB_PATH=os.path.join(BASE_DIR,'data','cyber_shield.db')
CONFIG=json.load(open(os.path.join(BASE_DIR,'config.json'),encoding='utf-8'))
app=Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv('SECRET_KEY') or 'dev-only-change-this-secret',
    MAX_CONTENT_LENGTH=16*1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE','0')=='1',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)
csrf=CSRFProtect(app)

@contextmanager
def get_db():
    con=sqlite3.connect(DB_PATH)
    con.row_factory=sqlite3.Row
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

def init_db():
    os.makedirs(os.path.dirname(DB_PATH),exist_ok=True)
    with get_db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL, last_login TEXT)""")
        user_columns={r['name'] for r in con.execute('PRAGMA table_info(users)').fetchall()}
        if 'last_login' not in user_columns:
            con.execute('ALTER TABLE users ADD COLUMN last_login TEXT')
        con.execute("""CREATE TABLE IF NOT EXISTS scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            url TEXT NOT NULL, domain TEXT, verdict TEXT NOT NULL, risk_score INTEGER NOT NULL,
            ml_probability REAL, heuristic_score INTEGER, reputation_status TEXT,
            reputation_json TEXT, reasons_json TEXT NOT NULL, scanned_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id))""")
        # Add fields to databases created by the earlier starter project.
        columns={r['name'] for r in con.execute('PRAGMA table_info(scans)').fetchall()}
        migrations={
            'domain':'ALTER TABLE scans ADD COLUMN domain TEXT',
            'ml_probability':'ALTER TABLE scans ADD COLUMN ml_probability REAL',
            'heuristic_score':'ALTER TABLE scans ADD COLUMN heuristic_score INTEGER',
            'reputation_status':'ALTER TABLE scans ADD COLUMN reputation_status TEXT',
            'reputation_json':'ALTER TABLE scans ADD COLUMN reputation_json TEXT',
            'reasons_json':'ALTER TABLE scans ADD COLUMN reasons_json TEXT',
        }
        for col,sql in migrations.items():
            if col not in columns: con.execute(sql)
        # Backfill the old starter's reasons column if present.
        oldcols={r['name'] for r in con.execute('PRAGMA table_info(scans)').fetchall()}
        if 'reasons' in oldcols and 'reasons_json' in oldcols:
            con.execute("UPDATE scans SET reasons_json=COALESCE(reasons_json,reasons,'[]')")
        admin_name=os.getenv('BOOTSTRAP_ADMIN_USER',CONFIG['bootstrap_admin']['username'])
        admin_pass=os.getenv('BOOTSTRAP_ADMIN_PASSWORD',CONFIG['bootstrap_admin']['password'])
        exists=con.execute('SELECT id FROM users WHERE username=?',(admin_name,)).fetchone()
        if not exists:
            con.execute('INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)',
                        (admin_name,generate_password_hash(admin_pass),'admin',datetime.now(timezone.utc).isoformat()))

def login_required(fn):
    @wraps(fn)
    def wrapper(*a,**kw):
        if not session.get('user_id'):
            flash('Sign in to continue.','warning'); return redirect(url_for('login'))
        return fn(*a,**kw)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*a,**kw):
        if session.get('role')!='admin':
            flash('Administrator permission is required.','danger'); return redirect(url_for('dashboard'))
        return fn(*a,**kw)
    return wrapper

def scan_url(raw_url,user_id):
    url=raw_url.strip()
    if len(url)>2048: raise ValueError('URL must be 2,048 characters or fewer.')
    if not url: raise ValueError('Enter a URL to analyse.')
    normalized=url if '://' in url else 'https://'+url
    parsed=urlparse(normalized)
    if parsed.scheme not in ('http','https') or not parsed.hostname:
        raise ValueError('Enter a valid HTTP or HTTPS URL.')
    heuristic=heuristic_analysis(normalized)
    ml=predict_phishing(normalized)
    # API calls are optional and use only credentials configured by the operator.
    reputation=check_reputation(normalized)
    components=[]
    if ml.get('available'): components.append((0.60,ml['probability']*100))
    components.append((0.20,heuristic['score']))
    if reputation.get('risk_score') is not None: components.append((0.20,reputation['risk_score']))
    total_weight=sum(w for w,_ in components)
    risk=round(sum(w*v for w,v in components)/total_weight) if total_weight else heuristic['score']
    if reputation.get('known_malicious'):
        risk=max(risk,90)
    if risk>=65: verdict='High Risk'
    elif risk>=30: verdict='Review'
    else: verdict='Lower Risk'
    reasons=list(heuristic['reasons'])
    if ml.get('available'):
        reasons.append(f"ML model phishing probability: {ml['probability']:.1%} (model artifact: {ml.get('model_version','unknown')}).")
    else:
        reasons.append('ML model is not trained/installed yet; heuristic result is shown until training is completed.')
    for item in reputation.get('findings',[]): reasons.append(item)
    if not reputation.get('configured_sources'):
        reasons.append('No reputation API is configured. Add API credentials in the local .env file to enable live checks.')
    now=datetime.now(timezone.utc).isoformat()
    with get_db() as con:
        scan_columns={r['name'] for r in con.execute('PRAGMA table_info(scans)').fetchall()}
        insert_columns=['user_id','url','domain','verdict','risk_score','ml_probability','heuristic_score',
                        'reputation_status','reputation_json','reasons_json','scanned_at']
        insert_values=[user_id,url,parsed.hostname,verdict,int(risk),
                       ml.get('probability') if ml.get('available') else None,
                       heuristic['score'],reputation.get('status'),json.dumps(reputation),json.dumps(reasons),now]
        # The previous starter schema required a legacy `reasons` column.
        # Continue filling it during migration so existing databases remain writable.
        if 'reasons' in scan_columns:
            insert_columns.insert(9,'reasons')
            insert_values.insert(9,json.dumps(reasons))
        sql=f"INSERT INTO scans({','.join(insert_columns)}) VALUES({','.join(['?']*len(insert_columns))})"
        con.execute(sql,insert_values)
    return {'url':url,'domain':parsed.hostname,'risk_score':int(risk),'verdict':verdict,
            'ml':ml,'heuristic':heuristic,'reputation':reputation,'reasons':reasons,'scanned_at':now}

@app.context_processor
def inject_globals(): return {'app_name':CONFIG['app_name']}

@app.route('/')
def index(): return redirect(url_for('dashboard')) if session.get('user_id') else render_template('index.html')

@app.route('/register',methods=['GET','POST'])
def register():
    if request.method=='POST':
        username=request.form.get('username','').strip()
        password=request.form.get('password','')
        import re
        if not re.fullmatch(r'[A-Za-z0-9_.-]{3,30}',username):
            flash('Username must be 3-30 characters using letters, numbers, dot, dash or underscore.','danger')
        elif len(password)<10:
            flash('Use a password with at least 10 characters.','danger')
        else:
            try:
                with get_db() as con:
                    con.execute('INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)',
                        (username,generate_password_hash(password),'user',datetime.now(timezone.utc).isoformat()))
                flash('Account created. Sign in to continue.','success'); return redirect(url_for('login'))
            except sqlite3.IntegrityError: flash('That username is already registered.','danger')
    return render_template('register.html')

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        username=request.form.get('username','').strip(); password=request.form.get('password','')
        with get_db() as con: user=con.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
        if user and check_password_hash(user['password_hash'],password):
            session.clear(); session.permanent=True
            session.update(user_id=user['id'],username=user['username'],role=user['role'])
            with get_db() as con: con.execute('UPDATE users SET last_login=? WHERE id=?',(datetime.now(timezone.utc).isoformat(),user['id']))
            return redirect(url_for('admin') if user['role']=='admin' else url_for('dashboard'))
        flash('Invalid username or password.','danger')
    return render_template('login.html')

@app.route('/logout',methods=['POST'])
@login_required
def logout(): session.clear(); return redirect(url_for('index'))

@app.route('/dashboard')
@login_required
def dashboard():
    with get_db() as con:
        scans=con.execute('SELECT * FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 8',(session['user_id'],)).fetchall()
        count=con.execute('SELECT COUNT(*) n FROM scans WHERE user_id=?',(session['user_id'],)).fetchone()['n']
    return render_template('dashboard.html',scans=scans,count=count,model_status=os.path.exists(os.path.join(BASE_DIR,'models','phishing_url_model.joblib')))

@app.route('/scan',methods=['POST'])
@login_required
def scan():
    try:
        result=scan_url(request.form.get('url',''),session['user_id'])
        return render_template('result.html',result=result)
    except ValueError as e:
        flash(str(e),'danger'); return redirect(url_for('dashboard'))

@app.route('/history')
@login_required
def history():
    with get_db() as con: scans=con.execute('SELECT * FROM scans WHERE user_id=? ORDER BY id DESC',(session['user_id'],)).fetchall()
    return render_template('history.html',scans=scans)

@app.route('/admin')
@admin_required
def admin():
    now=datetime.now(timezone.utc); since=(now-timedelta(days=13)).date().isoformat()
    with get_db() as con:
        users=con.execute('SELECT id,username,role,created_at,last_login FROM users ORDER BY id DESC').fetchall()
        scans=con.execute("""SELECT scans.*,users.username FROM scans JOIN users ON users.id=scans.user_id ORDER BY scans.id DESC LIMIT 25""").fetchall()
        total_scans=con.execute('SELECT COUNT(*) n FROM scans').fetchone()['n']
        total_users=con.execute("SELECT COUNT(*) n FROM users WHERE role='user'").fetchone()['n']
        flagged=con.execute("SELECT COUNT(*) n FROM scans WHERE verdict IN ('High Risk','Review')").fetchone()['n']
        today=con.execute('SELECT COUNT(*) n FROM scans WHERE substr(scanned_at,1,10)=?',(now.date().isoformat(),)).fetchone()['n']
        daily=con.execute('SELECT substr(scanned_at,1,10) day,COUNT(*) count FROM scans WHERE substr(scanned_at,1,10)>=? GROUP BY day ORDER BY day',(since,)).fetchall()
        verdicts=con.execute('SELECT verdict,COUNT(*) count FROM scans GROUP BY verdict').fetchall()
        top_rows=con.execute('SELECT domain,COUNT(*) count,MAX(risk_score) max_risk FROM scans WHERE domain IS NOT NULL GROUP BY domain ORDER BY count DESC LIMIT 7').fetchall()
        high_rows=con.execute("SELECT domain,COUNT(*) count,MAX(risk_score) max_risk FROM scans WHERE verdict='High Risk' AND domain IS NOT NULL GROUP BY domain ORDER BY max_risk DESC,count DESC LIMIT 7").fetchall()
    daymap={r['day']:r['count'] for r in daily}
    labels=[(now.date()-timedelta(days=i)).isoformat() for i in range(13,-1,-1)]
    analytics={'days':labels,'daily':[daymap.get(d,0) for d in labels],
       'verdict_labels':[r['verdict'] for r in verdicts], 'verdict_values':[r['count'] for r in verdicts],
       'top_domains':[{'domain':r['domain'],'count':r['count'],'risk':r['max_risk']} for r in top_rows]}
    return render_template('admin.html',users=users,scans=scans,total_scans=total_scans,total_users=total_users,
                           flagged=flagged,today=today,analytics=analytics,high_rows=high_rows)

@app.route('/api/scan',methods=['POST'])
@login_required
def api_scan():
    payload=request.get_json(silent=True) or {}
    try: return jsonify(scan_url(str(payload.get('url','')),session['user_id']))
    except ValueError as e: return jsonify({'error':str(e)}),400

@app.errorhandler(413)
def too_large(_): return 'Request too large.',413

init_db()
if __name__=='__main__':
    # Local development only. Use a production WSGI server when deploying.
    app.run(host='127.0.0.1',port=int(os.getenv('PORT','5000')),debug=False)
