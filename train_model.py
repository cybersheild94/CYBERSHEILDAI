"""Train the URL-only classifier using UCI PhiUSIIL (dataset ID 967).

Labels in the source: 1 = legitimate, 0 = phishing. The application model
uses 1 = phishing for predict_proba. URL-derived lexical features are extracted
both here and at inference, avoiding dependence on page features unavailable
from a pasted URL.
"""
import argparse, json, os, sys
from datetime import datetime, timezone
import pandas as pd
from urllib.parse import urlparse
import joblib
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.model_selection import StratifiedGroupKFold, GroupShuffleSplit
from sklearn.metrics import (classification_report, confusion_matrix, roc_auc_score,
                             precision_score, recall_score, f1_score, accuracy_score)
from ml_features import extract_features, FEATURE_NAMES

BASE=os.path.dirname(os.path.abspath(__file__))

def load_source(path=None):
    if path:
        df=pd.read_csv(path)
        cols={c.lower():c for c in df.columns}
        url_col=cols.get('url'); label_col=cols.get('label') or cols.get('class') or cols.get('target')
        if not url_col or not label_col: raise ValueError('CSV must contain URL and Label/Class/Target columns.')
        return df[url_col].astype(str),pd.to_numeric(df[label_col],errors='raise')
    from ucimlrepo import fetch_ucirepo
    dataset=fetch_ucirepo(id=967)
    X=dataset.data.features; y=dataset.data.targets
    cols={c.lower():c for c in X.columns}; ycols={c.lower():c for c in y.columns}
    if 'url' not in cols: raise ValueError('UCI response does not expose the expected URL column.')
    label_col=ycols.get('label') or list(y.columns)[0]
    return X[cols['url']].astype(str),pd.to_numeric(y[label_col],errors='raise')

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--fetch-uci',action='store_true',help='Download UCI PhiUSIIL dataset via ucimlrepo')
    ap.add_argument('--csv',help='Local CSV with raw URL and binary Label (UCI convention: 1 legitimate, 0 phishing)')
    ap.add_argument('--trees',type=int,default=350); args=ap.parse_args()
    if not args.fetch_uci and not args.csv: ap.error('Use --fetch-uci or --csv.')
    urls,source_labels=load_source(args.csv)
    # PhiUSIIL conventions: 0=phishing, 1=legitimate. Convert to 1=phishing.
    labels=(source_labels.astype(int)==0).astype(int)
    frame=pd.DataFrame([extract_features(u) for u in urls],columns=FEATURE_NAMES)
    valid=frame.notna().all(axis=1) & labels.notna()
    frame=frame.loc[valid]; labels=labels.loc[valid]; urls=urls.loc[valid]
    # Keep exact hostnames (including www/apex normalisation) in only one split.
    # This reduces same-host leakage compared with a row-random split.
    groups=[]
    for value in urls:
        candidate=str(value).strip()
        if '://' not in candidate: candidate='https://'+candidate
        host=(urlparse(candidate).hostname or candidate.lower()).lower()
        groups.append(host.removeprefix('www.'))
    groups=pd.Series(groups,index=frame.index)
    split_method='StratifiedGroupKFold: 5 folds, one 20% hostname-grouped hold-out'
    try:
        if groups.nunique()<5:
            raise ValueError('At least five unique host groups are required for stratified folds.')
        splitter=StratifiedGroupKFold(n_splits=5,shuffle=True,random_state=42)
        train_idx,test_idx=next(splitter.split(frame,labels,groups))
    except (ValueError,StopIteration):
        # Still keep host groups isolated if an unusual local CSV cannot be
        # stratified into five folds (for example, too few class-bearing hosts).
        splitter=GroupShuffleSplit(n_splits=1,test_size=.2,random_state=42)
        train_idx,test_idx=next(splitter.split(frame,labels,groups))
        split_method='GroupShuffleSplit: 20% hostname-grouped hold-out (stratification unavailable)'
    X_train,X_test=frame.iloc[train_idx],frame.iloc[test_idx]
    y_train,y_test=labels.iloc[train_idx],labels.iloc[test_idx]
    train_hosts=set(groups.iloc[train_idx]); test_hosts=set(groups.iloc[test_idx])
    if y_train.nunique()<2 or y_test.nunique()<2:
        raise ValueError('The grouped split did not place both classes in train and test. Provide a larger, more diverse labelled dataset.')
    model=RandomForestClassifier(n_estimators=args.trees,max_depth=None,min_samples_leaf=2,
          class_weight='balanced_subsample',n_jobs=-1,random_state=42)
    print(f'Training RandomForest on {len(X_train):,} rows; hold-out test {len(X_test):,} rows...')
    model.fit(X_train,y_train)
    pred=model.predict(X_test); proba=model.predict_proba(X_test)[:,list(model.classes_).index(1)]
    metrics={'accuracy':float(accuracy_score(y_test,pred)),'precision_phishing':float(precision_score(y_test,pred,zero_division=0)),
             'recall_phishing':float(recall_score(y_test,pred,zero_division=0)),'f1_phishing':float(f1_score(y_test,pred,zero_division=0)),
             'roc_auc':float(roc_auc_score(y_test,proba)),'confusion_matrix':confusion_matrix(y_test,pred).tolist(),
             'classification_report':classification_report(y_test,pred,output_dict=True,zero_division=0),
             'train_rows':len(X_train),'test_rows':len(X_test),'train_hosts':len(train_hosts),'test_hosts':len(test_hosts),'hostname_overlap':len(train_hosts & test_hosts),'split_method':split_method,'source':'UCI PhiUSIIL dataset ID 967' if args.fetch_uci else args.csv,
             'label_mapping':'source 0=phishing, 1=legitimate; application 1=phishing','trained_at':datetime.now(timezone.utc).isoformat()}
    os.makedirs(os.path.join(BASE,'models'),exist_ok=True)
    artifact={'model':model,'feature_names':FEATURE_NAMES,'version':'rf-1.0','metrics':metrics}
    joblib.dump(artifact,os.path.join(BASE,'models','phishing_url_model.joblib'))
    with open(os.path.join(BASE,'models','training_metrics.json'),'w',encoding='utf-8') as f: json.dump(metrics,f,indent=2)
    print(json.dumps({k:v for k,v in metrics.items() if k not in ('classification_report',)},indent=2))
    print('Saved model to models/phishing_url_model.joblib')

if __name__=='__main__': main()
