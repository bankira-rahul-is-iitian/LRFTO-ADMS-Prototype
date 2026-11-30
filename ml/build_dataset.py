#!/usr/bin/env python3
import argparse,pandas as pd
F=["DT","TP","TB","APAI","APS"]
p=argparse.ArgumentParser(); p.add_argument("--input",required=True); p.add_argument("--output",required=True); p.add_argument("--attack-ips",default="10.0.0.2,10.0.0.3"); a=p.parse_args()
d=pd.read_csv(a.input); need=set(F+["src_ip"])
if need-set(d.columns): raise SystemExit("missing columns: "+str(need-set(d.columns)))
d=d.replace([float("inf"),float("-inf")],pd.NA).dropna(subset=F)
d=d[(d.TP>0)&(d.DT>0)&(d.src_ip.astype(str)!="")].copy()
# Keep one latest snapshot per observed 5-tuple and switch; repeated polling rows
# are not independent training examples.
key=[c for c in ["dpid","src_ip","dst_ip","ip_proto","src_port","dst_port"] if c in d.columns]
if key: d=d.sort_values("timestamp").drop_duplicates(subset=key,keep="last")
ips={x.strip() for x in a.attack_ips.split(",")}; d["label"]=1
d.loc[d.src_ip.astype(str).isin(ips),"label"]=2
leg=d[d.label!=2].copy()
if len(leg):
    speed=leg.TB/leg.DT.clip(lower=.001); cutoff=speed.quantile(.8)
    d.loc[leg.index[speed>=cutoff],"label"]=0
d[F+["label"]].to_csv(a.output,index=False)
print("saved",a.output,"\nclass counts 0=elephant,1=mice,2=attack\n",d.label.value_counts().sort_index())
if set(d.label.unique())!={0,1,2}: print("WARNING: missing class; collect more representative data")
