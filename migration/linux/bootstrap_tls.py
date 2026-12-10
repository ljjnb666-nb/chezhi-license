#!/usr/bin/env python3
"""Local fixture TLS only. No public certificate enrollment or rotation."""
from pathlib import Path
import subprocess
import tempfile

from compose_plan import Hold, require

# License gateway's reviewed TLS boundary is loopback; admin uses exact SNI.
SCOPES={"origin":("IP","127.0.0.1"),"license":("IP","127.0.0.1"),
        "admin":("DNS","admin.fixture.invalid")}
NAMES=tuple(scope+"-tls-"+part for scope in SCOPES for part in ("cert","key"))
MAX_BYTES=8192
MIN_REMAINING=3600


def ssl(*args,data=None):
    try:
        r=subprocess.run(["/usr/bin/openssl",*args],input=data,
                         stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},timeout=10,check=True)
    except (OSError,subprocess.SubprocessError):
        raise Hold("bootstrap_tls_openssl") from None
    require(len(r.stdout)<=MAX_BYTES,"bootstrap_tls_output_limit")
    return r.stdout


def generate():
    result={}
    for scope,(kind,host) in SCOPES.items():
        key=ssl("genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256")
        cert=ssl("req","-x509","-new","-key","/dev/stdin","-days","2",
                 "-subj","/CN="+host,"-addext","subjectAltName="+kind+":"+host,
                 "-addext","basicConstraints=critical,CA:FALSE",
                 "-addext","keyUsage=critical,digitalSignature",
                 "-addext","extendedKeyUsage=serverAuth",data=key)
        result[scope+"-tls-key"]=key
        result[scope+"-tls-cert"]=cert
    return result


def verify(values):
    require(set(values)==set(NAMES),"bootstrap_tls_inventory")
    public_keys=set()
    for scope,(kind,host) in SCOPES.items():
        cert,key=(values[scope+"-tls-"+part] for part in ("cert","key"))
        require(all(isinstance(x,bytes) and 0<len(x)<=MAX_BYTES for x in (cert,key)),
                "bootstrap_tls_file_size")
        require(cert.startswith(b"-----BEGIN CERTIFICATE-----\n")
                and cert.endswith(b"-----END CERTIFICATE-----\n")
                and cert.count(b"-----BEGIN ")==1 and cert.count(b"-----END ")==1
                and key.startswith(b"-----BEGIN PRIVATE KEY-----\n")
                and key.endswith(b"-----END PRIVATE KEY-----\n")
                and key.count(b"-----BEGIN ")==1 and key.count(b"-----END ")==1,
                "bootstrap_tls_pem")
        pub=ssl("pkey","-pubout",data=key)
        cert_pub=ssl("x509","-pubkey","-noout",data=cert)
        require(pub==cert_pub and pub not in public_keys,"bootstrap_tls_key_match_or_reuse")
        public_keys.add(pub)
        san=ssl("x509","-noout","-ext","subjectAltName",data=cert)
        expected=("IP Address:" if kind=="IP" else "DNS:")+host
        require(san.decode("ascii").splitlines()[-1].strip()==expected,"bootstrap_tls_exact_san")
        ssl("x509","-noout","-checkend",str(MIN_REMAINING),data=cert)
        # Only the PUBLIC certificate needs a temporary file for OpenSSL verify.
        # Explicit trust is limited to this locally generated fixture certificate.
        with tempfile.TemporaryDirectory(prefix="chezhi-tls-verify-") as tmp:
            path=Path(tmp)/"cert.pem"
            path.write_bytes(cert)
            ssl("verify","-purpose","sslserver",
                "-verify_ip" if kind=="IP" else "-verify_hostname",host,
                "-no-CApath","-no-CAstore","-CAfile",str(path),str(path))
