from pathlib import Path
import json
s=Path(__file__).resolve().parent
base=(s/'baseline-provider-46cf61e.go.txt').read_text()
current=(s/'internal/guard/podman_provider.go').read_text()
def function(src,name):
    text=src[src.index('func (g *journaledPodman) '+name+'('):]
    return text.split('\nfunc ',1)[0].rstrip()
checks={name:function(base,name)==function(current,name) for name in ['current','native','create','apiState','publish','frozenFile']}
checks['execFinite_only_publication_method_replaced']=function(base,'execFinite')==function(current,'execFinite').replace('g.publishLive(', 'g.publish(')
if not all(checks.values()): raise RuntimeError('Preserved function changed: '+repr(checks))
print(json.dumps(checks,indent=2))
