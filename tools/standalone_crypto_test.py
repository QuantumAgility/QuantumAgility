import json, pathlib, subprocess, tempfile, sys
from pq_signing import export
from quantumagility.cli import main
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)
    keys={}
    pub={}
    for alg in ("Ed25519","ML-DSA-65"):
        keys[alg]=str(p/(alg+".key"))
        pub[alg]=str(p/(alg+".pub"))
        subprocess.run(["openssl","genpkey","-algorithm",alg,"-out",keys[alg]],check=True)
        subprocess.run(["openssl","pkey","-in",keys[alg],"-pubout","-out",pub[alg]],check=True)
    env=p/"env.json"; env.write_text("{}")
    report=sys.argv[1]
    bundle=p/"bundle.json"
    export(report,env,keys,bundle)
    args=["verify",str(bundle),"--ed",pub["Ed25519"],"--pq",pub["ML-DSA-65"]]
    assert main(args)==0
    print("DUAL_CLI_PASS")
    assert main(args[:-2])!=0
    print("MISSING_KEY_PASS")
    doc=json.loads(bundle.read_text()); doc["report"]="AAAA"; bundle.write_text(json.dumps(doc))
    assert main(args)!=0
    print("TAMPER_PASS")
    classical=p/"classical.json"
    export(report,env,{"Ed25519":keys["Ed25519"]},classical,"classical-v1")
    args=["verify",str(classical),"--ed",pub["Ed25519"]]
    assert main(args)!=0
    assert main(args+["--accept","classical-v1"])==0
    print("DOWNGRADE_POLICY_PASS")
