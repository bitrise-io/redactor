// nolint: testpackage
package redactor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// The inputs of the golden corpus are built here, so that no token of a provider is written out in
// a file; testdata/v1golden/v1.0.0.jsonl.gz keeps, by the id of an input, only where v1.0.0 put
// placeholders in it. To write it again:
//
//	go test -run '^TestWriteV1GoldenInputs$' . -args -write-golden-inputs=/tmp/v1golden-inputs.jsonl
//	cd testdata/v1golden && go run . /tmp/v1golden-inputs.jsonl
//
// The inputs file holds made-up tokens in clear: keep it out of the repository.

var writeGoldenInputs = flag.String("write-golden-inputs", "", "write the inputs of the golden corpus to this file") //nolint:gochecknoglobals

// goldenInput is an input of the golden corpus. A golden record is kept for every one that is
// always, and for any other only when v1.0.0 changed it.
type goldenInput struct {
	ID      string   `json:"id"`
	Src     string   `json:"src"`
	Mode    string   `json:"mode"`
	Key     string   `json:"k,omitempty"`
	Secrets []string `json:"secrets,omitempty"`
	In      string   `json:"in"`
	Always  bool     `json:"always,omitempty"`
}

// goldenID is what a golden record is found by: the hash of all that goes into the redaction.
func goldenID(mode, key string, secrets []string, in string) string {
	b, err := json.Marshal([]any{mode, key, secrets, in})
	if err != nil {
		panic(err)
	}

	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:])
}

// goldenReviewTokens are tokens of providers the reviews of 1.0.1 asked about, and
// goldenReviewContexts what stands around them in a line.
func goldenReviewTokens() []string {
	return []string{
		"ghp_" + rep("a1B2", 9),
		"github_pat_" + rep("a1B2", 6) + "_" + rep("c3D4", 15),
		"glpat-" + rep("a1B2", 9),
		"npm_" + rep("a1B2", 9),
		"hf_" + rep("a1B2", 8) + "c3",
		"hf_" + rep("a1B2", 9),
		"hf_" + rep("a1B2", 20),
		"bitpat_" + rep("a1B2_c3-", 4),
	}
}

var goldenReviewContexts = [][2]string{ //nolint:gochecknoglobals
	{"\x1b[32m", "\x1b[0m"},
	{"\x1b[1m", ""},
	{"\x1b[0;32m", ""},
	{`\u001b[32m`, ""},
	{"token%3D", ""},
	{"x%2F", ""},
	{"x%20", ""},
	{`{"msg":"line\n`, `"}`},
	{`{"msg":"tab\t`, `"}`},
	{"https://hooks.example.com/", "/run"},
	{"/home/ci/.secrets/", ""},
	{"cache/", ""},
	{"0~daDkX/", "+x"},
	{"abc+", "/Zz=="},
	{"SwiftCachingUpload 0~7yPIQx", "Zq=="},
	{"key 9xY", ""},
	{"", "_x"},
	{"MY_", ""},
	{"~", ""},
	{"-", ""},
	{"x=", ""},
	{"x:", ""},
	{`{"msg":"\u003c`, `\u003e"}`},
	{`a=1\u0026t=`, ""},
	{`{"msg":"\u0022`, `\u0022"}`},
	{`\x22`, `\x22`},
	{`\b`, ""},
	{`\f`, ""},
	{`\0`, ""},
	{"\x1b[0K", ""},
	{"\x1b[K", ""},
	{"\x1b[1A", ""},
	{`\x1b[32m`, `\x1b[0m`},
	{"^[[32m", "^[[0m"},
	{"x%252F", ""},
	{"x%u002F", ""},
	{"token=3D", ""},
	{"0x", ""},
	{"SwiftCachingUpload 0~" + rep("Kq7Zx2Lm9V", 8), "=="},
	{`[\"0\~` + rep("Kq7Zx2Lm9V", 6), `\=\=\"]`},
	{"0~" + rep("Kq7Zx2Lm9V", 13), "=="},
	{"x0~" + rep("Kq7Zx2Lm9V", 2), ""},
	{"a~Kq7", ""},
}

// goldenReviewLines are other lines the reviews of 1.0.1 asked about.
var goldenReviewLines = []string{ //nolint:gochecknoglobals
	"password: letmein:1234",
	"TOKEN: hunter2abc:",
	"secret: s3cr3tp4ss:/x",
	"api_token: deadbeefcafe0123:true",
	"passwd=secret:42",
	"login with password root:1234",
	"token: deploy:/Zx8KqW9vLm2Np4Rt",
	"token: DEPLOY:/Zx8KqW9vLm2Np4Rt",
	"password: my_pass:1234",
	"password: admin:hunter2",
	"api_key: ab:hunter2",
	"feature_flag:false deploy_ssh_private_key: timestamps:true verbose:false] RunnerInfo:{OS:Linux",
	"build_script_path: deploy_ssh_private_key: run_root_dir:/ci/work/_tmp] RunnerInfo:{OS:Linux",
	"TZ:UTC DEPLOY_TOKEN: REGISTRY_PUSH_TOKEN:[REDACTED] CI:true",
	"LANG:C.UTF-8 RELAY_SERVICE_API_KEY: TOOL_HOME:/opt/tool/share/default",
	"password=<sha256@0a1b2c3d>@xyz9Secret",
	"password: <sha256@0a1b2c3d>@hunter2tail",
	"api_key=<hmac@0a1b2c3d>@s3cr3t-9",
	"https://x-access-token:<hmac@0a1b2c3d>@github.com/acme/app.git",
	"https://gitlab-ci-token:<sha256@0a1b2c3d>@gitlab.com/a/b.git",
	"git clone https://x-access-token:<hmac@0a1b2c3d>@github.com/acme/app.git dir",
	"token:<hmac@0a1b2c3d>@github.com/acme/app.git",
	"password=<sha256@0a1b2c3d>@secret.part2",
	"x token:<hmac@0a1b2c3d>@host.example.com/x",
	"Authorization: /Zx9Qk2mP.aB3dE5",
	"Authorization=./secret.token",
	"grep -F -- authorization= /root/.bazelrc",
	"Authorization: ~/.config/auth.json",
	`authorization="./auth/header.txt"`,
	"Authorization: /Zx9Qk2mP/token.json",
	"Authorization: /root/.x9",
	"Authorization: Bearer /x.y",
	"password=<sha256@0a1b2c3d>#=",
	`password=<sha256@0a1b2c3d>\nasty`,
	"password=<sha256@0a1b2c3d>:pa:ss:",
	`password=<sha256@0a1b2c3d>\"`,
	`password="<sha256@0a1b2c3d>\n"`,
	"token=<sha256@0a1b2c3d>suffix",
	"token=suffix<sha256@0a1b2c3d>",
	`token="<sha256@0a1b2c3d>abc"`,
	"api_key=<sha256@0a1b2c3d>:<sha256@0a1b2c3d>",
	"https://<sha256@0a1b2c3d>:abc123secret@example.com/x",
	"deploy --password=<sha256@0a1b2c3d> --retries 3",
	"password=<sha256@0a1b2c3d> bar9",
	"password=<sha256@0a1b2c3d> bar baz",
	`password: "abc123" # note 2`,
	"password: <hmac@0a1b2c3d> # note 2",
	`secret: <sha256@0a1b2c3d> and "more" words`,
	`pAsswd:\ 0`,
	`password: \x41bc 9`,
	`{"password":"<sha256@0a1b2c3d>","x":"y9"}`,
	"password=<sha256@0a1b2c3d>,<hmac@0a1b2c3d>;x",
	"https://x-access-token:<hmac@0a1b2c3d>@github.com/a?token=SECRETVALUE123",
	"https://gitlab-ci-token:<hmac@0a1b2c3d>@gitlab.com/a/b.git?private_token=SECRETVALUE123",
	"https://api-key:<hmac@0a1b2c3d>@example.com/x#Zq8vT2mR9pL4kW7n",
	"https://x-access-token:<hmac@0a1b2c3d>@github.com/a?apikey=SECRETVALUE123",
	"git clone https://x-access-token:<hmac@0a1b2c3d>@github.com:443/acme/app.git dir",
	"https://token:<hmac@0a1b2c3d>@github.com/acme/<hmac@0a1b2c3d>/app.git?x=<sha256@0a1b2c3d>y",
	`{"log":"password:\n","stream":"stdout"}`,
	`{"log":"secret: \tabc def","level":"info"}`,
	`{"log":"password:\u003chunter2","stream":"stdout"}`,
	`password: \ hunter2`,
	`token:""0"0`,
	`token:""ab"cd`,
	`token=""0"0`,
	`{"token":""0"0}`,
	`password:''0'0`,
	`token:""0"\0`,
	`--token ""0"0`,
	`docker login -u ci -p ""0"0`,
	`token:""0)0`,
	`token:"a"]b`,
	`--token ""0))0`,
	"password: hunter_two:",
	"password: correct_horse_battery:",
	"token: ab_cd:true",
	"password: secret_value:[REDACTED]",
	"PASSWORD: my_pass:/a/b",
	"feature_flag:false deploy_ssh_private_key: is_verbose:true",
	"STORE_PASSWORD: OTHER_NAME:/a/b is_verbose:true CI:true",
	"password: my_pass:/a/b]",
	"token: my_pass:/a/b]",
	"password: correct_horse:/battery/staple]",
	"GIT_TOKEN: abc_def:/x/y]",
	"map[GIT_TOKEN: abc_def:/x/y]",
	"password: a_b:/c/d] BUILD:0",
	"deploy_ssh_private_key: run_root_dir:/ci/work]",
	"API_KEY: HUNTER2PASS:/x/y",
	"password: P4SSW0RD:[REDACTED]",
	"password: SECRET_X:****",
	"DEPLOY_TOKEN: DOCKER_LOGIN_TOKEN:[REDACTED] DOCKER_LOGIN_USER:[REDACTED] E2E_TESTING:true",
	"SSH_RSA_PRIVATE_KEY: STEPLIB_BUILD_STATUS:0 XDG_DATA_DIRS:/usr/local/share:/usr/share",
	"https://x-access-token:<hmac@0a1b2c3d>@github.com/a/b%3Fpassword%3Dhunter2",
	`https://x-access-token:<hmac@0a1b2c3d>@github.com/a/b\x3Fq=hunter2`,
	"https://x-access-token:<hmac@0a1b2c3d>@github.com/a/b:hunter2@other.com",
	"https://x-access-token:<hmac@0a1b2c3d>@github.com/a/b/password/hunter2",
	"https://x-access-token:<hmac@0a1b2c3d>@github.com/a/b/Zk9xQ2mPv8LrT4nW7yHs3JcB6dFg1aE5",
	"https://token:<hmac@0a1b2c3d>@hooks.example.com/services/T0ABCDEFG/B0ABCDEFGHI/aB3dE5fG7hI9jK1lM3nO5",
	"https://token:<hmac@0a1b2c3d>@example.com/api/webhooks/123456789012345678/aB3dE5fG7hI9jK1lM3nO5pQ7",
	"https://ci-token:<hmac@0a1b2c3d>@s3cr3tPart.more",
	"echo https://bot-token:<hmac@0a1b2c3d>@hooks.example.com/Zx9Qk2mPaB3dE5fG7hJ8kL0nQ2rT4vW6yZ8 done",
	"https://oauth2-token:<hmac@0a1b2c3d>@example.com",
	"https://x-access-token:<hmac@0a1b2c3d>@github.com/BitriseIO/iOS-App.git",
}

// goldenRound5Lines are the lines the fifth review probed with: quoted values with a quote or a
// bracket glued to their closing quote and more after it, placeholders in them, and escapes that begin
// a password, and the sixth: quotes glued before a placeholder in a bounded value.
func goldenRound5Lines() []string {
	token := "ghp_" + rep("aB3dE5gH7jK9", 3) + "abcd"

	return []string{
		`password: "a")"hunter two"`,
		`password="a"b)"hunter two three"`,
		`secret: "a"b)"hunter two"`,
		`password: 'a'b)'hunter two'`,
		`"password": "a"b]"hunter two"`,
		`password: "a"b` + token + `c)"hunter two"`,
		`password: "x"y<hmac@0123abcd>z)"hunter two three"`,
		`password: "a"b<hmac@0123abcd>c)"d e"`,
		`password="keep me"abc<hmac@0123abcd>x tail`,
		`x=$token= ]" {"password":"`,
		`token:""0"0`,
		`token:""0)0`,
		`token="a"b"\nc`,
		`token="token":"\t`,
		`"token":"<sha256@89abcdef>\t"keep me"`,
		`token="<hmac@0123abcd>x"y z"`,
		`password:\nabc,user=bob,id=<hmac@0123abcd>,msg=visible stuff here`,
		`password: \tb<hmac@0123abcd> cd`,
		`&keY= "0"0&"`,
		`token: "<hmac@0123abcd>"keep me" after`,
		`password="keep me"abc<hmac@0123abcd>x"y tail`,
		`GITHUB_TOKEN="ghp"_<hmac@0123abcd> git push origin main`,
		`--token "abc"x<hmac@0123abcd> --verbose`,
		`--token="abc"x<hmac@0123abcd> --verbose`,
		`token="ab"cd<hmac@0123abcd> next`,
		`token: "ab"cd<hmac@0123abcd> next`,
		`api_key='prod'.<hmac@0123abcd> region=us`,
		`curl -u "ci":<hmac@0123abcd> https://example.com/api`,
	}
}

// goldenReviewEnvs are env entries the reviews of 1.0.1 asked about.
var goldenReviewEnvs = [][2]string{ //nolint:gochecknoglobals
	{"API_KEY", "CORRECT_HORSE_BATTERY_STAPLE"},
	{"EXPORTED_ENVS", "FIRST_NAME, OTHER_NAME_2"},
	{"ENDPOINT", "/api/v1.0/hooks/Qx7vWz2Lm9Kp4Rt8Ys3Nb6HcQx7vWz2L"},
	{"URL_2", "https://hooks.example.com/tree/9f8e7d6c5b4a39281706f5e4d3c2b1a0"},
	{"URL_3", "x/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"MY_PATH", "qz8x-Kp3/mv7w-Rt2/ly5n-Hc9/bd4j-Wf6/tg1s-Ny0"},
	{"BUILD_LOG", "Debug-simdevice19/Build/Products/x86_64-Release/ABCDEF/v12/Kqz-Wvt/Hjm-Ly"},
	{"TARGET_BUILD_DIR", "/Users/ci/.tool-cache/derived-x/da5d0123456789abcdef0123456789ab/Build/Products/Debug-simdevice"},
	{"DB_PASSWORD", "SUPER_SECRET_2024"},
	{"COPY_SECRET_KEYS", "FIRST_NAME, OTHER_NAME"},
	{"SERVICE_URL", "/srv/app/v2.da5d0123456789abcdef0123456789ab"},
	{"REPO", "https://h.example.com/Qx7vWz2Lm9Kp4Rt8Ys3Nb6HcQx7vWz2L/repo.git"},
	{"URL_5", "srv/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_6", "https://gitlab.com/acme/sub/app/-/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"OBJECT_FILE", "/srv/out/module.da5d0123456789abcdef0123456789ab.o"},
	{"DB_PASSWORD_2", "<sha256@0a1b2c3d>abc123secret"},
	{"DestinationKeys", "SOME_ENV_NAME"},
	{"DEPLOY_PASSWORD", "<hunter two>"},
	{"api_key_id", "<unset>"},
	{"ASSET", "https://example.com/a/b.da5d0123456789abcdef0123456789ab.js"},
	{"BUILD_DIR", "/srv/app/build.da5d0123456789abcdef0123456789ab.d9/x"},
	{"GIT_SSH_URL", "git@github.com:acme/da5d0123456789abcdef0123456789ab01.git"},
	{"NOTIFY_URL", "https://example.com/da5d0123456789abcdef0123456789ab01/app.git"},
	{"URL", "https://hooks.example.com/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"SIGNING_KEY", "ABCDEF_GHIJKLMNOP_QRSTUV"},
	{"keychain_password", "*****"},
	{"REPO_2", "https://h.example.com/Qx7vWz2Lm9Kp4Rt8Ys3Nb6HcQx7vWz2L/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{"GIT_REPOSITORY_URL", "https://github.com/acme/da5d0123456789abcdef0123456789ab01.git"},
	{"MY_VALUE", "Qx7vWz2Lm9Kp4Rt8Ys3Nb6Hc1Jd5Fg0Ve2Xa7Zq4Pu"},
	{"API_TOKEN", "foo <sha256@0a1b2c3d> bar"},
	{"SUDO_COMMAND", "deploy --password=<sha256@0a1b2c3d> --retries 3"},
	{"DEPLOY_TOKEN", "[REDACTED]"},
	{"SDK_STAT_CACHE_PATH", "/Users/ci/.cache/dd/StatCaches.noindex/simdevice19.4-AB12-da5d0123456789abcdef0123456789ab.statcache"},
	{"SDK_STAT_CACHE_FILE", "/Users/ci/Library/StatCaches.noindex/simdevice19.4-AB12-da5d0123456789abcdef0123456789ab.statcache"},
	{"VERSIONED_URL", "/srv/app/v2.da5d0123456789abcdef0123456789ab/x"},
	{"ADMIN_PASSWORD", "ADMIN_PASSWORD"},
	{"MY_TOKEN", "<SuperSecret>"},
	{"API_KEYS", "FIRST_NAME"},
	{"MY_TOKEN", "<unset>"},
	{"URL_4", "https://github.com/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"repositoryUrl", "https://x-access-token:<hmac@0a1b2c3d>@github.com/acme/app.git"},
	{"SIGNING_KEY_2", `"<sha256@0a1b2c3d>", "abc"`},
	{"REPO_URL", "https://x-access-token:<hmac@0a1b2c3d>@github.com/a?apikey=SECRETVALUE123"},
	{"MY_VALUE", "X=aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", "pw=aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", "--value aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", ":aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git/info"},
	{"MY_VALUE", "https://github.com/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", "https://github.com/acme/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", "git@github.com:acme/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MASTER_KEYS", "PROD_PASS_2024"},
	{"KEYS", "PROD_PASS_2024"},
	{"DestinationKeys", "SECRETS_WORKER_TEMP_DIR"},
	{"URL_7", "https://evil.example.com/x/y/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_8", "https://git.example.com/x/y/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_9", "https://bitbucket.org/x/y/commits/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_10", "https://evil.example.com/x/y/-/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"DOT_FILE", "/Users/ci/.secret_Qx7vWz2Lm9Kp4Rt8Ys3Nb6HcQx7vWz2LaB3dE5gH7jK9"},
	{"DOT_DIR", "/Users/ci/.Qx7vWz2Lm9Kp4Rt8Ys3Nb6HcQx7vWz2LaB3dE5gH7jK9/Build"},
	{"DOT_FILE_2", "/Users/ci/.name-da5d0123456789abcdef0123456789ab.json"},
	{"MY_VALUE", "/Users/ci/.Zk9xQ2mPv8LrT4nW7yHs3JcB6dFg1aE5/build/x"},
	{"MY_VALUE", "/x/.a1b2c3d4e5f6a7b8c9d0/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1sec"},
	{"MY_VALUE", "/x/.aws/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1sec"},
	{"MY_VALUE", "/Users/ci/.cache/Zk9xQ2mPv8LrT4nW7yHs3JcB6dFg1aE5/x"},
	{"MY_VALUE", "/x/.cache/zk9xq2mpv8lrt4nw7yhs3jcb6dfg1ae5/build-products/x"},
	{"TARGET_BUILD_DIR", "/Users/ci/.bitrise/cache/xcode-dd/da5d0fa3c274ad09/Build/Products/Debug-iphonesimulator/React-rendererdebug"},
	{"MY_VALUE", "key:acme/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", "TOKEN:acme/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", "pw:x/da5d0123456789abcdef0123456789ab01.git"},
	{"MY_VALUE", "x:a/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", "https://github.com/-/aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1secretapp.git"},
	{"MY_VALUE", "git@forge:acme/da5d0123456789abcdef0123456789ab01.git"},
	{"URL_11", "https://digit.example/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_12", "https://legit.example.com/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_13", "https://github.com.evil.io/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_14", "https://bitbucket.org.evil.com/acme/app/commits/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_15", "https://gitx.attacker.io/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_16", "https://gitlab.example.com/acme/app/-/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_17", "https://api.github.com/repos/acme/app/commits/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_18", "https://ci.example.com/redirect?to=https://gitlab.com/acme/app/-/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{"URL_19", "https://gitlab.com/acme/app/-/hooks/Qx7vWz2Lm9Kp4Rt8Ys3Nb6Hc1Jd5Fg0Ve2Xa7Zq4Pu"},
	{"URL_20", "https://gitlab.example.com/acme/app/-/hooks/Qx7vWz2Lm9Kp4Rt8Ys3Nb6Hc1Jd5Fg0Ve2Xa7Zq4Pu"},
	{"BUILD_LOG", "https://github.com/BitriseIO/iOS-App/commit/0123456789abcdef0123456789abcdef01234567"},
	{"BUILD_LOG", "https://gitlab.com/BitriseIO/iOS-App/-/commit/0123456789abcdef0123456789abcdef01234567"},
	{"BUILD_LOG", "https://github.com/Qx7vWz2Lm9Kp4Rt8Ys3N/app/commit/0123456789abcdef0123456789abcdef01234567"},
	{"BUILD_LOG", "https://github.com/BitriseIO/Qx7vWz2Lm9Kp4Rt8Ys3N/commit/0123456789abcdef0123456789abcdef01234567"},
	{"BUILD_LOG", "https://ci.example.com/BitriseIO/iOS-App/commit/0123456789abcdef0123456789abcdef01234567"},
	{"BUILD_LOG", "https://gitlab.com/BitriseIO/iOS-App/-/hooks/Qx7vWz2Lm9Kp4Rt8Ys3Nb6Hc1Jd5Fg0Ve2Xa7Zq4Pu"},
	{"APP_KEYS", "MY_SUPER_SECRET_PASSWORD"},
	{"RELEASE_KEYS", "LIVE_KEY_ABCDEF_XYZ"},
	{"SIGN_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"ENC_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"KEYSTORE_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"AWS_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"STRIPE_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"UPLOAD_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"ROOT_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"ADMIN_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"LIVE_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"KEY_NAMES", "OTHER_ENV_NAME,NEXT_ONE"},
	{"_KEYS", "OTHER_ENV_NAME,NEXT_ONE"},
	{"SourceKeys", "OTHER_ENV_NAME,NEXT_ONE"},
	{"COPY_ENV_NAMES", "OTHER_ENV_NAME,NEXT_ONE"},
	{"BUILD_LOG", "qz8x-Kp3/mv7w-Rt2/ly5n-Hc9/bd4j-Wf6/tg1s-Ny0/repo.git"},
	{"KEY_VARS", "HUNTER_TWO"},
	{"PIN_VARS", "HUNTER_TWO"},
}

// goldenDeclaredSecrets and goldenDeclaredLines are declared secrets and lines next to them.
var (
	goldenDeclaredSecrets = []string{"note", "hunter2", "foo", "abc123"} //nolint:gochecknoglobals
	goldenDeclaredLines   = []string{                                    //nolint:gochecknoglobals
		`password: "abc" # note`,
		"token=<sha256@0a1b2c3d>hunter2",
		"password: <sha256@0a1b2c3d> x hunter2 9",
		"x <sha256@0a1b2c3d>hunter2",
		"db_password: foo horse battery staple",
		"deploy --password=abc123 --retries 3",
	}
)

// goldenProbes are lines and env entries (with a key) the fourth review of 1.0.1 probed, each with
// the secrets declared before it.
var goldenProbes = []struct { //nolint:gochecknoglobals
	secrets []string
	key, in string
}{
	{nil, "", "https://u:<hmac@0123abcd>@part1.part2/word"},
	{nil, "", "https://u:<hmac@0123abcd>@hunter2pass.x/word"},
	{nil, "", "https://u:<hmac@0123abcd>@Sup3rS3cretP4ss.com/a"},
	{nil, "", "https://u:<hmac@0123abcd>@github.com/acme/app.git"},
	{nil, "", "https://u:<hmac@0123abcd>@github.com/acme/app.git/x/y"},
	{nil, "", "https://ho" + "oks.slack.com/services/T0ABCDEFG/B0ABCDEFG/abcdefghijklmnopqrstuvwx"},
	{nil, "", "https://u:<hmac@0123abcd>@ho" + "oks.slack.com/services/T0ABCDEFG/B0ABCDEFG/abcdefghijklmnopqrstuvwx"},
	{nil, "", "https://u:<hmac@0123abcd>@ho" + "oks.slack.com/T0ABCDEFG/abcdefghijklmnopqrstuvwx"},
	{nil, "", "https://u:<hmac@0123abcd>@example.com/abcdefghijklmnopqrstuvwxyzABCDE/x"},
	{nil, "", "https://u:<hmac@0123abcd>@example.com/aB3dE5fG7hI9jKlMnOpQrStUvWx/x"},
	{nil, "", "https://u:<hmac@0123abcd>@example.com/aB3dEfGhIjKlMnOpQrStUv.wXyZ1/x"},
	{nil, "", "https://u:<hmac@0123abcd>@example.com/hunter2/x"},
	{nil, "", "https://u:<hmac@0123abcd>@example.com/a.b/c.d.e"},
	{nil, "", "https://u:<hmac@0123abcd>@di" + "scord.com/api/webhooks/123/abc"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/MyS3cr3tPassw0rd/x"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/s3cr3t/p4ss"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc~def/ghi"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/<hmac@0123abcd>/abc"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc/<hmac@0123abcd>"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io:8080/abc"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc?token=hunter2"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc#frag"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc%2Fdef"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc:def"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc/def:ghi"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/-/abc"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/.../abc"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/a..b/abc"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/../abc"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/~/abc"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc@def/x"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc\"def"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc'def"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc def"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc<def"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc>def"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc\\def"},
	{nil, "", "https://u:<hmac@0123abcd>@x.io/abc@x.io/def"},
	{nil, "", "https://u:<hmac@0123abcd>@sk-ABCdef.x/abc"},
	{nil, "", "https://u:<hmac@0123abcd>@my.secret.pass/abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@part1.part2/word"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@hunter2pass.x/word"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@Sup3rS3cretP4ss.com/a"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@github.com/acme/app.git"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@github.com/acme/app.git/x/y"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@ho" + "oks.slack.com/services/T0ABCDEFG/B0ABCDEFG/abcdefghijklmnopqrstuvwx"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@ho" + "oks.slack.com/T0ABCDEFG/abcdefghijklmnopqrstuvwx"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@example.com/abcdefghijklmnopqrstuvwxyzABCDE/x"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@example.com/aB3dE5fG7hI9jKlMnOpQrStUvWx/x"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@example.com/aB3dEfGhIjKlMnOpQrStUv.wXyZ1/x"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@example.com/hunter2/x"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@example.com/a.b/c.d.e"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@di" + "scord.com/api/webhooks/123/abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/MyS3cr3tPassw0rd/x"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/s3cr3t/p4ss"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc~def/ghi"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/<hmac@0123abcd>/abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc/<hmac@0123abcd>"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io:8080/abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc?token=hunter2"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc#frag"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc%2Fdef"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc:def"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc/def:ghi"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/-/abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/.../abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/a..b/abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/../abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/~/abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc@def/x"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc\"def"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc'def"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc def"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc<def"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc>def"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc\\def"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@x.io/abc@x.io/def"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@sk-ABCdef.x/abc"},
	{nil, "", "https://x-access-token:<hmac@0123abcd>@my.secret.pass/abc"},
	{nil, "", "https://x-access-token:pa55@s3cr3tPart.more/word@github.com/acme/app.git"},
	{nil, "", "https://x-access-token:pa55@s3cr3t.more/word"},
	{nil, "", "https://user:pa55@s3cr3t.more/word@github.com/acme/app.git"},
	{nil, "", "https://user:hunter2@github.com/acme/app.git"},
	{nil, "", "https://user:gh" + "p_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5@github.com/acme/app.git"},
	{nil, "", "https://user:hunter2@github.com/acme/app.git/x/Sup3rS3cr3tTok3nV4lu3"},
	{nil, "", "https://user:p@ss@w0rd.io/a/b"},
	{nil, "", "https://x-access-token:p@ss@w0rd.io/a/b"},
	{[]string{"hunter2"}, "", "https://x-access-token:hunter2@more.part/a/b"},
	{[]string{"hunter2"}, "", "https://x-access-token:hunter2@Xyz.io/a/b"},
	{[]string{"pa55"}, "", "https://x-access-token:pa55@Tail.io/Q/b"},
	{[]string{"pa55"}, "", "https://x-access-token:pa55@Tail.io"},
	{nil, "", "PASSWORD: HUNTERTWO:[REDACTED]"},
	{nil, "", "TOKEN: ABC_DEF:/x/y"},
	{nil, "", "TOKEN: AB_CD:****"},
	{nil, "", "password: AB_CD:/x/y"},
	{nil, "", "password: AB_CD:/x/y EF_GH:/a/b"},
	{nil, "", "password: CI:true AB_CD:/x/y hunter2"},
	{nil, "", "password: AB_CD:/x/y\\thunter2"},
	{nil, "", "password: AB_CD:/x/y hunter2:/a/b"},
	{nil, "", "password: AB_CD:/x/y:/hunter2/x"},
	{nil, "", "password: AB_CD:~/hunter2/x"},
	{nil, "", "password: AB_CD:/x/y]"},
	{nil, "", "password: AB_CD:/x/Sup3rS3cr3tTok3nV4lu3Sup3rS3cr3tTok3nV4lu3"},
	{nil, "", "password: AB_CD:/x/gh" + "p_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"},
	{nil, "", "password: AB_CD:[REDACTED] EF:hunter2"},
	{nil, "", "password: AB_CD:[REDACTED] EFG:1234"},
	{nil, "", "password: AB_CD:[REDACTED] EFG:12345"},
	{nil, "", "password: AB_CD:/x/y/"},
	{nil, "", "password: AB_CD:/./."},
	{nil, "", "password: AB_CD:/-/-"},
	{nil, "", "password: AB_CD:/../.."},
	{nil, "", "password=AB_CD:/x/y"},
	{nil, "", "\"password\": \"AB_CD:/x/y\""},
	{nil, "", "export PASSWORD=AB_CD:/x/y"},
	{nil, "", "secret: AB_CD:/x/y"},
	{nil, "", "api_key: AB_CD:/x/y"},
	{nil, "", "DEPLOY_TOKEN: DOCKER_LOGIN_TOKEN:[REDACTED]"},
	{nil, "PASSWORD", "AB_CD:/x/y"},
	{nil, "X", "password: AB_CD:/x/y"},
	{nil, "", "password: AB_CD:/x/<hmac@283dbfed>"},
	{nil, "", "password: AB_CD:/x/<hmac@283dbfed>/y"},
	{nil, "", "TOKEN: AB_CD:/x/<hmac@283dbfed>"},
	{nil, "", "TOKEN: AB_CD:[REDACTED] <hmac@283dbfed>"},
	{nil, "", "TOKEN: AB_CD:/x/y <hmac@283dbfed>"},
	{nil, "", "password: AB_CD:/x/qZ8vK2mWnR5tLpXcYbHs4dFgJ0aEuTiO"},
	{nil, "", "password: AB_CD:/x/qZ8vK2mWnR5tLpXcYbHs4dFgJ0aEuTiO7rQ1"},
	{nil, "", "password: AB_CD:/x/0f3a9c1e7b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a"},
	{nil, "", "password: AB_CD:/x/ey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxIn0.abcdefghijklmnopqrstuvwxyz0123456789ABCD"},
	{nil, "", "password: AB_CD:/x/AK" + "IAABCDEFGHIJKLMNOP"},
	{nil, "", "password: AB_CD:/x/y bi" + "tpat_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	{nil, "", "key=/x/qZ8vK2mWnR5tLpXcYbHs4dFgJ0aEuTiO7rQ1"},
	{nil, "", "ls /x/qZ8vK2mWnR5tLpXcYbHs4dFgJ0aEuTiO7rQ1"},
	{nil, "", "/Users/ci/.cache/abc/gh" + "p_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5/Build"},
	{nil, "", "/Users/ci/.cache/abc/qZ8vK2mWnR5tLpXcYbHs4dFgJ0aEuTiO7rQ1/Build"},
	{nil, "", "/Users/ci/.cache/abcdefghijklmnopqrstuvwxyzabcdef12/Build"},
	{nil, "", "/Users/ci/.cache/qzvkmwnrtlpxcybhsdfgjaeutiorqab12/Build"},
	{nil, "", "/Users/ci/.qzvkmwnrtlpxcybhsdfgjaeutiorqab12/Build"},
	{nil, "", "/Users/ci/.qzvkmwnrtlpxcy7bhsdfgjaeutiorqab12/Build"},
	{nil, "", "token=/Users/ci/.cache/qzvkmwnrtlpxcybhsdfgjaeutiorqab12zz/Build"},
	{nil, "", "/Users/ci/.cache/da5d0fa3c274ad09/Build"},
	{nil, "", "/Users/ci/.cache/da5d0fa3c274ad09da5d0fa3c274ad09/Build"},
	{nil, "", "/Users/ci/.cache/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6/Build"},
	{nil, "", "password=/Users/ci/.cache/x/Build"},
	{nil, "", "/Users/ci/.cache/AK" + "IAABCDEFGHIJKLMNOP/Build"},
	{nil, "", "/Users/ci/.cache/x/AK" + "IAABCDEFGHIJKLMNOP"},
	{nil, "", "git clone https://x-access-token:<hmac@0123abcd>@github.com/acme/AK" + "IAABCDEFGHIJKLMNOP"},
	{nil, "", "git clone https://x-access-token:<hmac@0123abcd>@github.com/AK" + "IAABCDEFGHIJKLMNOP/x/y"},
	{nil, "", "git clone https://x-access-token:<hmac@0123abcd>@github.com/acme/gh" + "p_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"},
	{nil, "", "git clone https://x-access-token:<hmac@0123abcd>@github.com/acme/hf" + "_aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgH"},
	{nil, "", "git clone https://x-access-token:<hmac@0123abcd>@github.com/acme/bi" + "tpat_aaaaaaaaaaaaaaaaaaaaaaa"},
	{nil, "", "git clone https://x-access-token:<hmac@0123abcd>@github.com/acme/xo" + "xb-1234-abcd"},
	{nil, "", "/ci/MY_ENV_VARS=PASSWORD: \\t/b<hmac@0123abcd>A_B, C_Dx-access-token:]~"},
	{nil, "", "/ci/MY_ENV_VARS=PASSWORD: <hmac@ca686a2d><hmac@0123abcd><hmac@885c6cd8>, C_Dx-access-token:<hmac@7aa9b1d3>"},
	{nil, "", "ci-token:AK" + "IAABCDEFGHIJKLMNOPEF_GH:/commit/0https://"},
	{nil, "", "ci-token:<hmac@90245b85>EF_GH:/commit/0https://"},
	{nil, "", "ci-token:AK" + "IAABCDEFGHIJKLMNOPEF_GH:/a/b"},
	{nil, "", "ci-token:AK" + "IAABCDEFGHIJKLMNOP AB_CD:/a/b"},
	{nil, "", "password: AK" + "IAABCDEFGHIJKLMNOP AB_CD:/a/b"},
	{nil, "", "password: <hmac@90245b85> AB_CD:/a/b"},
	{nil, "", "password: <hmac@90245b85>"},
	{nil, "", "ci-token:<hmac@90245b85>EF:1"},
	{nil, "", "password: AB_CD:/x/<hmac@90245b85>"},
	{nil, "", "PASSWORD: \\t/b<hmac@0123abcd>A_B, C_Dx-access-token:]~"},
	{nil, "", "PASSWORD: /b<hmac@0123abcd>A_B, C_Dtoken:x"},
	{nil, "", "PASSWORD: b<hmac@0123abcd>A_B, C_D token:x"},
	{nil, "", "PASSWORD: b<hmac@0123abcd>A_B, C_D"},
	{nil, "", "PASSWORD: b<hmac@0123abcd>ab, cd token:x"},
	{nil, "", "password: b<hmac@0123abcd>ab, cd token:x"},
	{nil, "", "password: b<hmac@0123abcd>ab, cd"},
	{nil, "", "password: b<hmac@0123abcd>\"ab\", cd token:x"},
	{nil, "", "password: b<hmac@0123abcd>ab; cd token:x"},
	{nil, "", "password: <hmac@0123abcd>ab, cd token:x"},
	{nil, "", "password: hunter2, cd token:x"},
	{nil, "", "password: hunter2, cd"},
	{nil, "", "password=b<hmac@0123abcd>ab, cd token=x"},
	{nil, "", "password: AK" + "IAABCDEFGHIJKLMNOPEF_GH:/a/b"},
	{nil, "", "password: AK" + "IAABCDEFGHIJKLMNOPEF_GH:****"},
	{nil, "", "password: AK" + "IAABCDEFGHIJKLMNOPCI:true"},
	{nil, "", "password: AK" + "IAABCDEFGHIJKLMNOPCI:true hunter2"},
	{nil, "", "ci-token:AK" + "IAABCDEFGHIJKLMNOPCI:"},
	{nil, "", "token=AK" + "IAABCDEFGHIJKLMNOPXY_ZW:[REDACTED]"},
	{nil, "", "token=bi" + "tpat_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaXY_ZW:[REDACTED]"},
	{nil, "", "token=ey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxIn0.abcdefghijklmnopqrstuvwxyz0123456789ABCD=XY_ZW:/a/b"},
	{nil, "", "token=--" + "---BE" + "GIN RSA PRIVATE KEY-----MIIabc-----END RSA PRIVATE KEY-----XY_ZW:/a/b"},
	{nil, "", "password: b<hmac@0123abcd>ab, cdx-access-token:]~"},
	{nil, "", "password: b<hmac@0123abcd>ab, cd token:]~"},
	{nil, "", "password: b<hmac@0123abcd>ab, cd token:]"},
	{nil, "", "password: b<hmac@0123abcd>ab, cd token:~"},
	{nil, "", "password: hunter2, cd token:]~"},
	{nil, "", "password: <hmac@0123abcd>ab, cd token:]~"},
	{nil, "", "x <hmac@0123abcd> password: ab, cd token:]~"},
	{nil, "", "password: ab, cd token:]~"},
	{nil, "", "PASSWORD: b<hmac@0123abcd>A_B, C_Dx-access-token:]~"},
	{nil, "", "PASSWORD: b<hmac@0123abcd>A_B, C_D token:]~"},
	{nil, "", "PASSWORD: \\t/b<hmac@0123abcd>A_B, C_D token:]~"},
	{nil, "", "PASSWORD: \\tb<hmac@0123abcd>A_B, C_D token:]~"},
	{nil, "", "PASSWORD: \\t/b<hmac@0123abcd>A_B, C_D token:x"},
	{nil, "", "PASSWORD: \\t/b<hmac@0123abcd>A_B, C_D"},
	{nil, "", "PASSWORD: \\t/b<hmac@0123abcd>ab, cd token:x"},
	{nil, "", "PASSWORD: \\t/b<hmac@0123abcd>ab, cd"},
	{nil, "", "PASSWORD: \\t/b<hmac@0123abcd>ab cd"},
	{nil, "", "PASSWORD: <hmac@92cd8404> cd"},
	{nil, "", "PASSWORD: <hmac@ca686a2d><hmac@0123abcd><hmac@7475bb11> cd"},
	{nil, "", "PASSWORD: <hmac@ca686a2d> cd"},
	{nil, "", "PASSWORD: <hmac@ca686a2d><hmac@0123abcd> cd"},
	{nil, "", "PASSWORD: \\tb cd"},
	{nil, "", "PASSWORD: \\tb<hmac@0123abcd> cd"},
	{nil, "", "password: \\tb<hmac@0123abcd> cd"},
	{nil, "", "password: \\nb<hmac@0123abcd> cd"},
	{nil, "", "password: \\ b<hmac@0123abcd> cd"},
	{nil, "", "password: x\\ b<hmac@0123abcd> cd"},
	{nil, "", "password: b<hmac@0123abcd> cd"},
	{nil, "", "password: <hmac@0123abcd>b cd"},
	{nil, "", "password: <hmac@0123abcd><hmac@0123abcd> cd"},
	{nil, "", "password: \"\\tb<hmac@0123abcd>\" cd"},
	{nil, "", "password: \\tb cd"},
	{nil, "", "password: hunter<hmac@0123abcd> cd"},
	{nil, "", "password: hunter2<hmac@0123abcd> cd"},
	{nil, "", "password: \\thunter2 cd"},
	{nil, "", "password: hunter2 cd"},
	{nil, "DestinationKeys", "MY_SUPER_SECRET_PASSWORD"},
	{nil, "SourceKeys", "HUNTER_TWO"},
	{nil, "destinationkeys", "HUNTER_TWO"},
	{nil, "EXPORTED_ENVS", "CORRECT_HORSE_BATTERY_STAPLE"},
	{nil, "MY_VARS", "A_B"},
	{nil, "TF_VARS", "HUNTER_TWO, X_Y"},
	{nil, "KEYSTORE_VARS", "HUNTER_TWO"},
	{nil, "PASSWORD_VARS", "HUNTER_TWO"},
	{nil, "PASS_ENVS", "HUNTER_TWO"},
	{nil, "BUILD_ENV_NAMES", "HUNTER_TWO"},
	{nil, "GITHUB_ENVS", "HUNTER_TWO"},
	{nil, "KEY_VARS", "HUNTER_TWO"},
	{nil, "SIGNING_ENVS", "HUNTER_TWO"},
	{nil, "AWS_VARS", "HUNTER_TWO"},
	{nil, "PIN_VARS", "HUNTER_TWO"},
	{nil, "PIN", "HUNTER_TWO"},
	{nil, "SECRET_ENVS", "HUNTER_TWO"},
	{nil, "", "DestinationKeys=HUNTER_TWO"},
	{nil, "", "EXPORTED_ENVS=HUNTER_TWO"},
	{nil, "", "password: DestinationKeys=HUNTER_TWO"},
	{nil, "", "git clone git@github.com:acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "key:acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "token=x.y:acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "password=a.b:acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "password: a.b/acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "token: x/acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "token=x/acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "ls x/acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "ls a@b:acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "token=a@b:acme/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567.git"},
	{nil, "", "https://gitlab.evil.example/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{nil, "", "https://x.io/?u=https://github.com/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{nil, "", "token=https://github.com/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{nil, "", "https://github.com/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567?token=0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{nil, "", "https://evil.io/github.com/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{nil, "", "https://evil.io//github.com/acme/app/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{nil, "", "https://evil.io/x//github.com/a/b/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{nil, "", "https://evil.io/?x=//github.com/a/b/commit/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
	{nil, "", "TOKEN: AB_CD:/x/AK" + "IAABCDEFGHIJKLMNOP"},
	{nil, "", "TOKEN: AK" + "IAABCDEFGHIJKLMNOPEF_GH:/a/b"},
	{nil, "", "TOKEN: AK" + "IAABCDEFGHIJKLMNOPCI:true"},
	{nil, "", "token: \\tb<hmac@0123abcd> cd"},
	{nil, "", "TOKEN: AB_CD:/x/AK" + "IAABCDEFGHIJKLMNOP/y"},
	{nil, "", "FOO_TOKEN: BAR_DIR:/home/ci/AK" + "IAABCDEFGHIJKLMNOP"},
	{nil, "", "TOKEN: <hmac@90245b85>CI:true"},
	{nil, "", "TOKEN: <hmac@490fbb91><hmac@90245b85>"},
	{nil, "", "token: <hmac@fa384a34><hmac@0123abcd> cd"},
	{nil, "", "token='abc')\\nx=\"keep me\""},
	{nil, "", "--token \"abc\")\\nnext line keep"},
	{nil, "", "token=\"abc\"\\nx=keep"},
	// The over-redaction of 1.0.1 the migration dry runs of its consumers found, and what next to it
	// is still redacted.
	{nil, "BITRISE_CACHE_HIT__gradle-cache-key", rep("9a8b7c6d", 8)},
	{nil, "BITRISE_CACHE_HIT__gradle-cache-key", "token=abc123def456"},
	{nil, "BITRISE_CACHE_HIT_gradle", rep("9a8b7c6d", 8)},
	{nil, "EXPO_UNSAFE_DOTENV_KEYS", "PORT,API_URL,SENTRY_DSN"},
	{nil, "EXPO_UNSAFE_DOTENV_KEYS", "PORT"},
	{nil, "API_DOTENV_KEYS", "PORT,API_URL"},
	{nil, "GIT_CLONE_COMMIT_MESSAGE_BODY", "Docs: set the Authorization: Bearer <token>. Then run it with --correlation-key abc"},
	{nil, "GIT_CLONE_COMMIT_MESSAGE_BODY", "fix: drop gh" + "p_" + rep("a1B2", 9) + " from the config"},
	{[]string{"hunter2"}, "RELEASE_NOTES", "the password is hunter2"},
	{nil, "BITRISE_GIT_CHANGED_FILES", "Pods/OpenWrapSDK/OpenWrapSDK.xcframework/ios-arm64_x86_64-simulator/OpenWrapSDK.framework/Headers/OpenWrapSDK.h"},
	{nil, "BITRISE_GIT_CHANGED_FILES", "Pods/Acme/Acme.xcframework/kJ8sQ2mZ7xT4vB9nR1cW6yH3fD5gL0pAoEiUuY4a/Acme.framework/Acme"},
	{nil, "", "./gradlew :feature:secret:test :feature:password:clean"},
	{nil, "", "./gradlew :feature:secret:test --password=hunter2 -Psigning.password=hunter3"},
	{nil, "", "bazel test //feature/secret:tests //feature/password:lib"},
	{nil, "", "git config --global url.\"https://x-access-token:${GITHUB_TOKEN}@github.com/\".insteadOf \"https://github.com/\""},
	{nil, "", "git clone https://user:${A}xyz@github.com/acme/app.git"},
}

// goldenCorpus collects the inputs of the golden corpus, each once.
type goldenCorpus struct {
	inputs []goldenInput
	seen   map[string]bool
}

func (c *goldenCorpus) add(in goldenInput) {
	in.ID = goldenID(in.Mode, in.Key, in.Secrets, in.In)
	if !c.seen[in.ID] {
		c.seen[in.ID] = true
		c.inputs = append(c.inputs, in)
	}
}

func (c *goldenCorpus) line(src, in string) {
	c.add(goldenInput{Src: src, Mode: "line", In: in, Always: true})
}

func (c *goldenCorpus) env(src, key, value string) {
	c.add(goldenInput{Src: src, Mode: "kv", Key: key, In: value, Always: true})
}

// example adds the variants of an example as lines and the example as an env value.
func (c *goldenCorpus) example(src, example string) {
	for _, v := range variants(example) {
		c.line(src, v)
	}

	c.env(src, neutralKey, example)
}

func (c *goldenCorpus) addReviews() {
	for _, token := range goldenReviewTokens() {
		for _, around := range goldenReviewContexts {
			c.example("reviewer", around[0]+token+around[1])
		}
	}

	for _, l := range goldenReviewLines {
		c.example("reviewer", l)
	}

	for _, l := range goldenRound5Lines() {
		c.example("reviewer", l)
	}

	for _, token := range goldenReviewTokens() {
		c.example("reviewer", "https://token:<hmac@0a1b2c3d>@github.com/acme/app.git?access_token="+token)
	}

	for _, e := range goldenReviewEnvs {
		c.line("reviewer", e[0]+"="+e[1])
		c.env("reviewer", e[0], e[1])
		c.env("reviewer", neutralKey, e[1])
	}

	for _, p := range goldenProbes {
		in := goldenInput{Src: "probe", Mode: "line", Secrets: p.secrets, In: p.in, Always: true}
		if p.key != "" {
			in.Mode, in.Key = "kv", p.key
		}

		c.add(in)
	}

	for _, secret := range goldenDeclaredSecrets {
		for _, l := range goldenDeclaredLines {
			c.add(goldenInput{Src: "declared", Mode: "line", Secrets: []string{secret}, In: l, Always: true})

			for _, key := range []string{"DB_PASSWORD", neutralKey} {
				c.add(goldenInput{Src: "declared", Mode: "kv", Key: key, Secrets: []string{secret}, In: l, Always: true})
			}
		}
	}
}

func (c *goldenCorpus) addRuleExamples() {
	for _, name := range slices.Sorted(maps.Keys(signatureExamples)) {
		for _, example := range signatureExamples[name] {
			c.example("signature "+name, example)
		}
	}

	for _, set := range slices.Sorted(maps.Keys(skipSetExamples)) {
		for _, entry := range skipSetExamples[set] {
			for _, keep := range entry.keeps {
				c.line("skipset "+set, keep)
				c.env("skipset "+set, neutralKey, keep)
			}
		}
	}
}

func (c *goldenCorpus) addCorpora(tb testing.TB) {
	tb.Helper()

	for _, file := range []string{"lines.jsonl", "env.jsonl"} {
		for i, e := range jsonlEntries(tb, file) {
			in := goldenInput{Src: fmt.Sprintf("ordinary/%s:%d", file, i+1), Mode: "line", In: e.V}
			if e.K != "" {
				in.Mode, in.Key = "kv", e.K
			}

			c.add(in)
		}
	}

	logs, err := filepath.Glob(filepath.Join(sampleLogs, "*.log.gz"))
	require.NoError(tb, err)
	sort.Strings(logs)

	for _, log := range logs {
		for i, l := range readLog(tb, log, 0) {
			c.add(goldenInput{Src: fmt.Sprintf("buildlogs/%s:%d", filepath.Base(log), i+1), Mode: "line", In: l})
		}
	}
}

// goldenInputs are the inputs of the golden corpus: the inputs of the reviews and the examples of
// the rules and the skip sets, with variants and as env values, and every line or env entry of the
// ordinary corpora and the sample logs.
func goldenInputs(tb testing.TB) []goldenInput {
	tb.Helper()

	c := &goldenCorpus{seen: map[string]bool{}}
	c.addReviews()
	c.addRuleExamples()
	c.addCorpora(tb)

	return c.inputs
}

// TestWriteV1GoldenInputs writes the inputs of the golden corpus for testdata/v1golden, when
// -write-golden-inputs names a file.
func TestWriteV1GoldenInputs(t *testing.T) {
	if *writeGoldenInputs == "" {
		t.Skip("-write-golden-inputs names no file")
	}

	f, err := os.Create(*writeGoldenInputs)
	require.NoError(t, err)

	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)

	inputs := goldenInputs(t)
	for _, in := range inputs {
		require.NoError(t, enc.Encode(in))
	}

	require.NoError(t, f.Close())
	t.Logf("%d inputs written to %s", len(inputs), *writeGoldenInputs)
}
