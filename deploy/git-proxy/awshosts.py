# Regenerate/check cloud-proxy's AWS list on a Prowler bump. Offline: boto3 resolves endpoints locally.
# docker run --rm --network none -e BERITE_PROXY_ROLE=cloud -v $PWD/deploy/git-proxy/entrypoint.sh:/e.sh:ro --entrypoint sh berite-git-proxy:1.11.3-b17 \
#   -c "printf '1 0\ncloud aws\n' >/tmp/l; sed 's|) follow ;;|) n=1; render </tmp/l; cat /tmp/filter; exit ;;|' /e.sh | sh" > /tmp/filter.txt
# docker run -i --network none --read-only --cap-drop ALL --tmpfs /tmp -e HOME=/tmp -v $PWD/deploy/git-proxy/awshosts.py:/a.py:ro \
#   --entrypoint python berite-prowler:5.55.0-b1 /a.py < /tmp/filter.txt
# Must print "amazonaws hosts not passed: 0" and "refused" for every tenant-owned line; add a NOT PASSED name to aws_svc.
import ast, os, re, sys, boto3, prowler

filt = [re.compile(l.strip(), re.I) for l in sys.stdin if l.strip()]
root = os.path.join(os.path.dirname(prowler.__file__), "providers/aws")

# 1. boto3 service names Prowler creates clients for: AWSService(super().__init__(<name>|__class__.__name__)) + .client("x")
svcs, other = set(), set()
for d, _, fs in os.walk(root):
    for f in fs:
        if not f.endswith(".py"):
            continue
        src = open(os.path.join(d, f)).read()
        tree = ast.parse(src)
        for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
            for c in ast.walk(cls):
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "__init__" \
                        and isinstance(c.func.value, ast.Call) and getattr(c.func.value.func, "id", "") == "super" and c.args:
                    a = c.args[0]
                    if isinstance(a, ast.Constant) and isinstance(a.value, str):
                        svcs.add(a.value)
                    elif isinstance(a, ast.Attribute) and a.attr == "__name__":
                        svcs.add(cls.name.lower())
        for c in ast.walk(tree):
            if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "client" and c.args \
                    and isinstance(c.args[0], ast.Constant) and isinstance(c.args[0].value, str):
                svcs.add(c.args[0].value)
        for u in re.findall(r"https?://[A-Za-z0-9.-]+", src):
            other.add(u)

s = boto3.session.Session(aws_access_key_id="AKIAEXAMPLE", aws_secret_access_key="x")
known = set(s.get_available_services())
unknown = sorted(svcs - known)  # AWSService names that aren't boto3 names (classes that override self.service)
hosts, miss = {}, {}
for svc in sorted(svcs & known):
    regions = s.get_available_regions(svc) or ["us-east-1"]
    for r in regions + ["us-east-1"]:
        try:
            h = s.client(svc, region_name=r).meta.endpoint_url.split("://")[1].split("/")[0]
        except Exception as e:  # noqa: BLE001 - report, don't stop
            miss.setdefault(svc, f"{type(e).__name__}: {e}")
            continue
        hosts.setdefault(h, svc)
# S3 virtual-hosted bucket + S3 Control account endpoints, as botocore builds them
for r in ["us-east-1", "eu-west-1", "ap-southeast-2"]:
    hosts[f"demo-bucket.s3.{r}.amazonaws.com"] = "s3 bucket"
    hosts[f"123456789012.s3-control.{r}.amazonaws.com"] = "s3control"
hosts["demo-bucket.s3.amazonaws.com"] = "s3 bucket"
hosts["ip-ranges.amazonaws.com"] = "ip-ranges.json (requests)"

bad = sorted(h for h in hosts if h.endswith(".amazonaws.com") and not any(p.match(h + ":443") for p in filt))
print("services", len(svcs), "hosts", len(hosts), "amazonaws hosts not passed:", len(bad))
for h in bad:
    print("  NOT PASSED", h, "<-", hosts[h])
print("non-boto3 service names:", unknown)
print("resolve errors:", miss)
print("non-amazonaws hosts:", sorted(h for h in hosts if not h.endswith(".amazonaws.com")))
print("URLs in Prowler's AWS source:", sorted(u for u in other if "amazonaws" in u or "github" in u or "gitlab" in u or "shodan" in u))
# tenant-owned hosts must all be refused
for t in ["ec2-203-0-113-5.compute-1.amazonaws.com", "ec2-203-0-113-5.eu-west-1.compute.amazonaws.com",
          "attacker-elb-1234.us-east-1.elb.amazonaws.com", "abcdef1234.execute-api.us-east-1.amazonaws.com",
          "attacker-bucket.s3-website-us-east-1.amazonaws.com", "attacker-bucket.s3-website.eu-west-1.amazonaws.com",
          "abc.lambda-url.us-east-1.on.aws", "x.cloudfront.net", "a.b.c.d.amazonaws.com", "evil.amazonaws.com"]:
    print("tenant-owned", t, "PASSED (bad)" if any(p.match(t + ":443") for p in filt) else "refused")
