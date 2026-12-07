"""Real loopback collector and ephemeral signing keys; never production keys."""
import tempfile
from pathlib import Path
from evidence_bundle import crypto
from quantumagility.dsse import ALGS, capture_and_sign, verify_report
from wire_validation import validate

def main():
    with tempfile.TemporaryDirectory() as tmp:
        keys, pubs = {}, {}
        for alg in ALGS:
            keys[alg] = Path(tmp)/alg
            pubs[alg] = Path(tmp)/(alg+".pub")
            crypto(["genpkey","-algorithm",alg,"-out",str(keys[alg])])
            pubs[alg].write_bytes(crypto(["pkey","-in",str(keys[alg]),"-pubout"]))
        result = verify_report(capture_and_sign(validate, keys), pubs, require_capture=True)
        assert result["verified"] and result["capture_claim"]
        assert len(result["wire_replay"]) == 6
        assert all(row["wire_status"] == ["PASS","PASS"] for row in result["wire_replay"])
        print("CAPTURE_DSSE_PASS")

if __name__ == "__main__":
    main()
