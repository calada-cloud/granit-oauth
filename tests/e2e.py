import base64
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

FERRISKEY = "http://ferriskey:3333"
ISSUER = f"{FERRISKEY}/realms/calada"
PASSWORD = "Granit-Sample-2026!"


def http(method, path, body=None, token=None, cookie=None):
    form = isinstance(body, str)
    headers = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if cookie:
        headers["Cookie"] = cookie
    data = body.encode() if form else json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(FERRISKEY + path, data, headers, method=method)
    opener = urllib.request.build_opener(NoRedirect)
    try:
        answer = opener.open(request, timeout=10)
    except urllib.error.HTTPError as error:
        if error.code not in (302, 303):
            sys.exit(f"FAIL {method} {path}: {error.code} {error.read().decode()}")
        answer = error
    text = answer.read().decode()
    cookies = "; ".join(c.split(";")[0] for c in answer.headers.get_all("Set-Cookie") or [])
    return (json.loads(text) if text.startswith(("{", "[")) else text), cookies


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def tokens(realm, **form):
    path = f"/realms/{realm}/protocol/openid-connect/token"
    return http("POST", path, urllib.parse.urlencode(form))[0]


def person(username):
    return tokens("calada", grant_type="password", client_id="psql", username=username,
                  password=PASSWORD, scope="openid granit")


def claims(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


class Session:
    """The PostgreSQL protocol, as far as a token and simple queries need it."""

    def __init__(self, role, token, options=None, tls=True):
        self.closed, self.error = False, None
        self.socket = socket.create_connection(("postgres", 5432), 10)
        if tls:
            self.socket.sendall(struct.pack("!ii", 8, 80877103))
            assert self.socket.recv(1) == b"S"
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            self.socket = context.wrap_socket(self.socket)
        startup = {"user": role, "database": "app"} | ({"options": options} if options else {})
        fields = b"".join(f"{k}\0{v}\0".encode() for k, v in startup.items()) + b"\0"
        self.socket.sendall(struct.pack("!ii", len(fields) + 8, 196608) + fields)
        for kind, body in self.messages():
            step = struct.unpack("!i", body[:4])[0] if kind == b"R" else None
            if step == 10:
                first = f"n,,\x01auth=Bearer {token}\x01\x01".encode()
                self.send(b"p", b"OAUTHBEARER\0" + struct.pack("!i", len(first)) + first)
            elif step == 11:
                self.send(b"p", b"\x01")
            elif step not in (None, 0, 12):
                self.error = f"the server asks for the authentication method {step}"
            if kind == b"Z" or self.error:
                return

    def send(self, kind, body):
        self.socket.sendall(kind + struct.pack("!i", len(body) + 4) + body)

    def read(self, size):
        data = b""
        while len(data) < size:
            chunk = self.socket.recv(size - len(data))
            if not chunk:
                raise ConnectionError
            data += chunk
        return data

    def messages(self):
        while True:
            try:
                kind = self.read(1)
                body = self.read(struct.unpack("!i", self.read(4))[0] - 4)
            except (ConnectionError, OSError):
                self.closed, self.error = True, self.error or "closed"
                return
            if kind == b"E":
                self.error = next(f[1:] for f in body.decode().split("\0") if f.startswith("M"))
            yield kind, body

    def query(self, sql):
        if self.closed:
            return self.error
        self.error, rows = None, []
        self.send(b"Q", sql.encode() + b"\0")
        for kind, body in self.messages():
            if kind == b"D":
                size = struct.unpack("!i", body[2:6])[0]
                rows.append(body[6:6 + size].decode())
            if kind == b"Z":
                break
        return self.error or " ".join(rows)


def with_password(role, password, sql):
    return subprocess.run(["psql", "-h", "postgres", "-U", role, "-d", "app", "-Atqc", sql],
                          env=os.environ | {"PGPASSWORD": password}, capture_output=True, text=True)


def platform(sql):
    answer = with_password("postgres", "superuser", sql)
    if answer.returncode:
        sys.exit(f"FAIL {sql}: {answer.stderr}")
    return answer.stdout.strip()


def setting(name, value):
    text = value if isinstance(value, str) else json.dumps(value)
    platform(f"alter system set granit_oauth.{name} = '{text}'")


def allow(*access):
    setting("access", [{"role": r, "claim": c, "value": v} for r, c, v in access])
    platform("select pg_reload_conf()")
    time.sleep(0.3)


def same(what, expected, got):
    if expected != got:
        sys.exit(f"FAIL {what}: expected {expected!r}, got {got!r}")
    print(f"ok   {what}")


def refused(what, role, token, **options):
    session = Session(role, token, **options)
    if session.error is None:
        sys.exit(f"FAIL {what}: connected as {session.query('select current_user')}")
    print(f"ok   {what}")


def realm():
    admin = tokens("master", grant_type="password", client_id="admin-cli", username="admin",
                   password="admin")["access_token"]
    base = "/realms/calada"

    def call(method, path, body=None):
        return http(method, base + path, body, admin)[0]

    def identifier(path, field, value):
        items = call("GET", path)
        items = items if isinstance(items, list) else items["data"]
        return next(item["id"] for item in items if item[field] == value)

    http("POST", "/realms", {"name": "calada"}, admin)
    call("POST", "/client-scopes", {"name": "granit", "protocol": "openid-connect", "is_default": False})
    scope = identifier("/client-scopes", "name", "granit")
    for name, config in [("audience", {"included.client.audience": "granit"}),
                         ("group-membership", {"claim.name": "groups", "prefix.org": "true"})]:
        call("POST", f"/client-scopes/{scope}/protocol-mappers", {
            "name": name, "mapper_type": f"oidc-{name}-mapper",
            "config": config | {"access.token.claim": "true"}})
    common = {"protocol": "openid-connect", "enabled": True}
    call("POST", "/clients", common | {
        "client_id": "psql", "name": "psql", "client_type": "public", "public_client": True,
        "direct_access_grants_enabled": True, "oauth_device_code_grant_enabled": True})
    call("POST", "/clients", common | {
        "client_id": "boutique-api", "name": "boutique-api", "client_type": "confidential",
        "service_account_enabled": True})
    ids = {client: identifier("/clients", "client_id", client) for client in ("psql", "boutique-api")}
    for client in ids.values():
        call("PUT", f"/clients/{client}/optional-client-scopes/{scope}")
    call("POST", f"/clients/{ids['psql']}/redirects", {"value": f"{FERRISKEY}/callback", "enabled": True})
    people = {}
    for username in ("lea", "paul"):
        call("POST", "/users", {"username": username, "firstname": username, "lastname": username,
                                "email": f"{username}@example.org", "email_verified": True})
        people[username] = identifier("/users", "username", username)
        call("PUT", f"/users/{people[username]}/reset-password",
             {"credential_type": "password", "temporary": False, "value": PASSWORD})
    for alias, member in (("exemple", "paul"), ("other", "lea")):
        call("POST", "/organizations", {"name": alias, "alias": alias})
        organization = f"/organizations/{identifier('/organizations', 'alias', alias)}"
        call("POST", f"{organization}/members", {"user_id": people[member]})
        call("POST", f"{organization}/groups", {"name": "web"})
        group = identifier(f"{organization}/groups", "name", "web")
        call("POST", f"{organization}/groups/{group}/members", {"user_id": people[member]})
    secret = call("GET", f"/clients/{ids['boutique-api']}/client-secret")["client_secret"]
    return people, secret


def approve(username, code):
    query = urllib.parse.urlencode({
        "response_type": "code", "client_id": "psql", "redirect_uri": f"{FERRISKEY}/callback",
        "scope": "openid", "state": "s", "code_challenge_method": "S256",
        "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"})
    _, session = http("GET", f"/realms/calada/protocol/openid-connect/auth?{query}")
    _, signed_in = http("POST", "/realms/calada/login-actions/authenticate?client_id=psql",
                        {"username": username, "password": PASSWORD}, cookie=session)
    http("POST", "/realms/calada/device/verify", {"user_code": code, "action": "approve"}, cookie=signed_in)


def psql(username, role, sql):
    process = subprocess.Popen(
        ["psql", "-w", "-Atc", sql, f"host=postgres dbname=app user={role} sslmode=require "
                                    f"oauth_issuer={ISSUER} oauth_client_id=psql"],
        env=os.environ | {"PGOAUTHDEBUG": "UNSAFE"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    seen = ""
    for line in process.stderr:
        seen += line
        if code := re.search(r"enter the code: (\S+)", line):
            approve(username, code[1])
            break
    out, rest = process.communicate(timeout=60)
    return out.strip() or seen + rest


def main():
    for _ in range(60):
        try:
            urllib.request.urlopen(f"{FERRISKEY}/health/ready", timeout=2)
            break
        except OSError:
            time.sleep(1)
    people, secret = realm()
    keys = http("GET", "/realms/calada/protocol/openid-connect/jwks.json")[0]
    lea, paul = person("lea"), person("paul")
    application = tokens("calada", grant_type="client_credentials", client_id="boutique-api",
                         client_secret=secret, scope="openid granit")["access_token"]
    if "--explore" in sys.argv:
        return print(json.dumps([claims(paul["access_token"]), claims(application)], indent=1))
    token = lea["access_token"]
    who = "select current_user || ' ' || system_user"
    insert = "insert into orders (name) values ('basalte')"

    refused("nobody connects before the module is configured", "read", token)
    setting("issuer", ISSUER)
    setting("audience", "granit")
    setting("keys", keys)
    allow()
    refused("nobody connects when the access list is empty", "read", token)

    allow(("read", "sub", people["lea"]))
    same("a person connects with psql and a FerrisKey token, without a password",
         f"read oauth:{people['lea']}", psql("lea", "read", who))
    same("read can read", "granite", Session("read", token).query("select name from orders"))
    same("read cannot write", "permission denied for table orders", Session("read", token).query(insert))
    for role in ("write", "app", "postgres"):
        refused(f"read does not open {role}", role, token)
    refused("somebody who is not listed is refused", "read", paul["access_token"])
    refused("an ID token is refused", "read", lea["id_token"])
    refused("a refresh token is refused", "read", lea["refresh_token"])
    refused("a token without the audience is refused", "read", tokens(
        "calada", grant_type="password", client_id="psql", username="lea", password=PASSWORD,
        scope="openid")["access_token"])
    refused("a token of another realm is refused", "read", tokens(
        "master", grant_type="password", client_id="admin-cli", username="admin",
        password="admin")["access_token"])
    refused("a token whose signature is changed is refused", "read", token[:-8] + "AAAAAAAA")
    refused("a connection without TLS is refused", "read", token, tls=False)
    everybody = json.dumps([{"role": "write", "claim": "sub", "value": people["lea"]}]).replace(" ", "")
    refused("the client cannot send its own access list", "write", token,
            options=f"-c granit_oauth.access={everybody}")

    service = claims(application)["sub"]
    allow(("write", "sub", service), ("app", "groups", "/exemple/web"))
    same("an application connects with its own token", f"write oauth:{service}", Session("write", application).query(who))
    same("write can write", "", Session("write", application).query(insert))
    same("write cannot change the schema", "permission denied for schema public",
         Session("write", application).query("create table notes (id int)"))
    member = paul["access_token"]
    same("a member of a group connects", f"app oauth:{people['paul']}", Session("app", member).query(who))
    refused("a group of the same name in another organization is refused", "app", token)
    same("admin can change the schema", "", Session("app", member).query("create table notes (id int)"))
    same("read and write reach the tables created later", "0",
         Session("write", application).query("select count(*) from notes"))
    refused("a person who lost their access is refused", "read", token)

    allow(("read", "sub", people["lea"]), ("read", "groups", "/exemple/web"))
    kept, closed = Session("read", token), Session("read", member)
    same("two people read at the same time", "granite granite",
         " ".join(s.query("select name from orders where id = 1") for s in (kept, closed)))
    pid = kept.query("select pg_backend_pid()")
    allow(("read", "sub", people["lea"]))
    terminated = "terminating connection due to administrator command"
    same("removing an access closes the session before its next query", terminated, closed.query(insert))
    same("that query did nothing", "1", kept.query("select count(*) from orders where name = 'basalte'"))
    same("the session of somebody else stays open", pid, kept.query("select pg_backend_pid()"))
    platform("alter system set granit_oauth.access = 'not json'")
    platform("select pg_reload_conf()")
    time.sleep(0.3)
    refused("a list that cannot be read lets nobody in", "read", token)
    same("and closes the sessions", terminated, kept.query("select 1"))
    allow(("read", "sub", people["lea"]))
    hidden = "permission denied to examine \"granit_oauth.access\""
    same("an ordinary role cannot read the access list", hidden,
         Session("read", token).query("show granit_oauth.access"))
    visitor = with_password("visitor", "visitor", "show granit_oauth.access").stderr
    same("nor can a role with a password", True, hidden in visitor)

    setting("revision", "2147483647")
    platform("select pg_reload_conf()")
    time.sleep(0.3)
    same("the revision says which settings are loaded", "2147483647",
         with_password("visitor", "visitor", "show granit_oauth.revision").stdout.strip())

    setting("max_session", "2s")
    platform("select pg_reload_conf()")
    time.sleep(0.3)
    idle, busy = Session("read", token), Session("read", token)
    same("the client cannot change how long a session lasts",
         "parameter \"granit_oauth.max_session\" cannot be changed now", idle.query("set granit_oauth.max_session = 86400"))
    start = time.time()
    same("a session that runs a query is closed when its time is over", terminated,
         busy.query("do $$ begin loop begin perform pg_sleep(1); exception when others then null; end; end loop; end $$"))
    same("on time", True, time.time() - start < 4)
    same("and so is a session that does nothing", "0", platform(
        "select count(*) from pg_stat_activity where usename = 'read'"))


if __name__ == "__main__":
    main()
