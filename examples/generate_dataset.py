"""Generate the fictional sample corpus using a reproducible seed."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from analysis import dataset

def main():
    parser=argparse.ArgumentParser(description="Generate synthetic cases and separate truth map.")
    parser.add_argument("--seed",type=int,default=42)
    parser.add_argument("--count",type=int,default=20)
    parser.add_argument("--output",type=Path,default=Path(__file__).with_name("synthetic_dataset.json"))
    args=parser.parse_args()
    data=dataset(args.seed,args.count)
    args.output.write_text(json.dumps(data,ensure_ascii=False,indent=2,allow_nan=False)+"\n",encoding="utf-8")
    print(f"Wrote {len(data['cases'])} synthetic cases; no external data used.")
if __name__=="__main__":main()
