"""Stage opt-in CI test inputs; never print/copy a provider key to artifacts."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys


def public_policy(base):
    """Explicit fixture setup only; no provider authentication or model call."""
    image=(base/'image.id').read_text().strip()
    assert re.fullmatch('sha256:[0-9a-f]{64}',image)
    addresses=sorted({x[4][0] for x in socket.getaddrinfo('api.openai.com',443,socket.AF_INET,socket.SOCK_STREAM)})
    assert 1<=len(addresses)<=8 and all(ipaddress.ip_address(x).is_global for x in addresses)
    policy={'kind':'anv-direct-ip-egress-1','destinations':[{'host':'api.openai.com','addresses':addresses,'port':443}]}
    return image,json.dumps(policy,separators=(',',':')).encode()


def write_private_new(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        remaining=memoryview(data)
        while remaining:
            n=os.write(fd,remaining);assert n>0;remaining=remaining[n:]
        os.fchmod(fd,0o600);os.fsync(fd)
    finally:os.close(fd)


def main():
    if not __debug__:raise RuntimeError('Optimized fixture refused')
    assert len(sys.argv)==2 or len(sys.argv)==3 and sys.argv[2]=='--public-preflight'
    base=Path(sys.argv[1]).resolve(strict=True)
    if len(sys.argv)==3:
        # Return before even looking up the designated provider environment.
        # The existing actual-image capability uses only its fixed public
        # bootstrap token and makes no provider/model request.
        _,policy_bytes=public_policy(base)
        write_private_new(base/'preflight-policy.json',policy_bytes)
        return
    public=base.parent/'anv-real-codex-public'
    public.mkdir(mode=0o700,exist_ok=False)
    key=os.environ.get('ANV_TEST_OPENAI_API_KEY','')
    status={'classification':'BLOCKED_LIMITED_TEST_ACCOUNT_MISSING','real_agent_acceptance':False,
            'full_product_completion':False,'project_credentials_used':False}
    if not key:
        (public/'account-readiness.json').write_text(json.dumps(status,indent=2)+'\n')
        raise SystemExit('Dedicated spending-limited test account not provisioned; no provider call made')
    raw=key.encode()
    if not 12<=len(raw)<=16384 or not re.fullmatch(rb'sk-[A-Za-z0-9_-]+',raw):
        status['classification']='BLOCKED_TEST_AUTH_FORMAT'
        (public/'account-readiness.json').write_text(json.dumps(status,indent=2)+'\n')
        raise SystemExit('Dedicated test auth format refused; no provider call made')
    image,policy_bytes=public_policy(base)
    for path,data in [(base/'limited-provider.key',raw),(base/'online-policy.json',policy_bytes)]:
        write_private_new(path,data)
    inputs={'image':image,'policy_sha256':hashlib.sha256(policy_bytes).hexdigest(),
            'auth_sha256':hashlib.sha256(raw).hexdigest()}
    with (base/'private-inputs.json').open('x') as stream:
        os.chmod(stream.name,0o600);stream.write(json.dumps(inputs,separators=(',',':')))
    status['classification']='READY_FOR_EXPLICIT_REAL_TEST'
    status['provider_limit_scope']='owner attestation; spending limit configured at provider, not inferred from key syntax'
    (public/'account-readiness.json').write_text(json.dumps(status,indent=2)+'\n')


if __name__=='__main__':main()
