#!/usr/bin/env python3
import argparse,joblib,pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import accuracy_score,f1_score,classification_report,confusion_matrix
from sklearn.neighbors import KNeighborsClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier,AdaBoostClassifier,GradientBoostingClassifier
from sklearn.neural_network import MLPClassifier
F=["DT","TP","TB","APAI","APS"]
p=argparse.ArgumentParser(); p.add_argument("--data",required=True); p.add_argument("--output",required=True); a=p.parse_args()
d=pd.read_csv(a.data).dropna(subset=F+["label"]); counts=d.label.value_counts()
if len(counts)!=3 or counts.min()<5: raise SystemExit(f"Need >=5 rows in each of 3 classes. Counts={counts.to_dict()}")
X=d[F]; y=d.label.astype(int); X1,X2,y1,y2=train_test_split(X,y,test_size=.25,random_state=42,stratify=y)
models={
"KNN":make_pipeline(StandardScaler(),KNeighborsClassifier(5)),
"LogisticRegression":make_pipeline(StandardScaler(),LogisticRegression(max_iter=2000)),
"RandomForest":RandomForestClassifier(n_estimators=200,random_state=42,class_weight="balanced"),
"MLP":make_pipeline(StandardScaler(),MLPClassifier(hidden_layer_sizes=(64,32),max_iter=600,random_state=42)),
"AdaBoost":AdaBoostClassifier(n_estimators=100,random_state=42),
"GBDT":GradientBoostingClassifier(n_estimators=150,learning_rate=.05,max_depth=3,random_state=42)}
for name,m in models.items():
    m.fit(X1,y1); pred=m.predict(X2)
    print(f"\\n{name}: accuracy={accuracy_score(y2,pred):.4f} macro_F1={f1_score(y2,pred,average='macro'):.4f}")
    print(classification_report(y2,pred,zero_division=0)); print(confusion_matrix(y2,pred,labels=[0,1,2]))
joblib.dump({"model":models["GBDT"],"features":F,"labels":{0:"elephant",1:"mice",2:"attack"}},a.output)
print("Saved paper-selected GBDT:",a.output)
