from pathlib import Path
import hashlib,json
s=Path(__file__).resolve().parent
old=(s/'baseline-service-da935b5.go.txt').read_text();new=(s/'internal/guard/podman_service.go').read_text()
def function(src,name):
    part=src[src.index('func '+name+'('):].split('\nfunc ',1)[0]
    end=part.rfind('\n}')
    if end<0:raise RuntimeError('Function end missing')
    return part[:end+2]
checks={name:function(old,name)==function(new,name) for name in ['InitPodmanService','createPodmanProvision','serviceConfig','serviceDigest','loadPodmanProvision','serviceReadiness','ServePodman']}
checks['validate_only_discarded_bytes_call_changed']=function(old,'(p *podmanServiceRoot) validate')==function(new,'(p *podmanServiceRoot) validate').replace('actual, e := currentServiceToolFingerprint(t.Path, key != "seccomp")','actual, _, e := serviceToolFingerprint(t.Path, key != "seccomp")')
if not all(checks.values()):raise RuntimeError(repr(checks))
goldens={};chunk=bytes(1<<20)
for length in [134217727,134217728]:
    h=hashlib.sha256();left=length
    while left:
        size=min(left,len(chunk));h.update(chunk[:size]);left-=size
    goldens[str(length)]=h.hexdigest()
if goldens!={'134217727':'b45542b945159c42079edc0122130457f5cf1ace5d34a5bff0ac26377d1ab33c','134217728':'254bcc3fc4f27172636df4bf32de9f107f620d559b20d760197e452b97453917'}:raise RuntimeError('Golden mismatch')
print(json.dumps({'source_comparison':checks,'hashlib_goldens':goldens},indent=2))
