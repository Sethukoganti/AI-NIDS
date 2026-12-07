import json
from pathlib import Path

with open("backend/app/ml/class_profiles.json") as f:
    cp = json.load(f)

selected_feats = [
    "Init_Win_bytes_forward", "Init_Win_bytes_backward", 
    "Flow IAT Max", "Bwd Packets/s", "ACK Flag Count",
    "act_data_pkt_fwd", "Total Fwd Packets", "Destination Port"
]

for cls_name, cls_data in cp["profiles"].items():
    print(f"=== {cls_name} ===")
    for sf in selected_feats:
        f_data = cls_data["features"].get(sf, {})
        med = f_data.get("median")
        norm = f_data.get("normal_median")
        p95 = f_data.get("p95")
        ratio = f_data.get("ratio_vs_normal_median")
        print(f"  {sf:<26}: med={med}, norm_med={norm}, p95={p95}, ratio={ratio}")

