import { expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// The bootstrap installer's one security decision is the release base it will accept. Over
// plaintext the .sha256 sidecar travels the same channel as the archive it vouches for, so a
// transport attacker rewrites both and the checksum proves nothing. `ciao install` already
// refuses a non-https base (install.rs fetch_release_file, covered by its own unit test); these
// keep the shell path to the same rule, since it is the one a stranger runs first.
//
// Every case here exits at the guard, before any network call, so the suite stays offline.
const REAL_SCRIPT = new URL("./install.sh", import.meta.url).pathname;

// install.sh embeds the release key's public half, and no test may hold its private half, so every
// case runs a copy that trusts a throwaway key instead. That one line is the only difference, and
// the host test `the_embedded_key_is_one_ed25519_line_and_install_sh_carries_the_same_one` keeps
// the real line equal to scripts/release-signing.pub.
const KEYS = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-install-keys-"));
function keygen(name) {
	const file = path.join(KEYS, name);
	const made = Bun.spawnSync(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "release@ciaooo.app", "-f", file]);
	if (made.exitCode !== 0) throw new Error(`ssh-keygen failed: ${made.stderr}`);
	return file;
}
const TEST_KEY = keygen("release");
const OTHER_KEY = keygen("other");
const KEY_LINE = /^RELEASE_SIGNING_KEY='[^']*'$/m;
const SCRIPT = path.join(KEYS, "install.sh");
{
	const source = fs.readFileSync(REAL_SCRIPT, "utf8");
	if ((source.match(new RegExp(KEY_LINE.source, "gm")) ?? []).length !== 1)
		throw new Error("install.sh must carry exactly one RELEASE_SIGNING_KEY line");
	const pub = fs.readFileSync(`${TEST_KEY}.pub`, "utf8").trim();
	fs.writeFileSync(SCRIPT, source.replace(KEY_LINE, `RELEASE_SIGNING_KEY='${pub}'`));
}

function sign(key, file, namespace = "ciao-release") {
	const signed = Bun.spawnSync(["ssh-keygen", "-q", "-Y", "sign", "-f", key, "-n", namespace, file]);
	if (signed.exitCode !== 0) throw new Error(`ssh-keygen -Y sign failed: ${signed.stderr}`);
	return fs.readFileSync(`${file}.sig`);
}

// Must derive the same target install.sh derives from uname on the machine running the
// tests: aarch64 Mac for a dev checkout, x86_64 Linux in CI.
const CURRENT_TARGET =
	process.platform === "darwin" ? "aarch64-apple-darwin" : "x86_64-unknown-linux-gnu";
const OTHER_TARGET =
	process.platform === "darwin" ? "x86_64-unknown-linux-gnu" : "aarch64-apple-darwin";

async function install(env) {
	const child = Bun.spawn(["/bin/sh", SCRIPT], {
		env: { PATH: process.env.PATH, ...env },
		stdout: "pipe",
		stderr: "pipe",
	});
	const [out, err, code] = await Promise.all([
		new Response(child.stdout).text(),
		new Response(child.stderr).text(),
		child.exited,
	]);
	return { code, out, err };
}

test.each([
	["http://example.invalid/dist", "plaintext"],
	["file:///etc", "a local path"],
	["ftp://example.invalid", "another scheme entirely"],
	["ciaooo.app/dist", "a bare host with no scheme"],
])("a release base over %s is refused (%s)", async (base) => {
	const { code, err } = await install({ CIAO_BASE_URL: base });

	expect(code).toBe(1);
	expect(err).toContain("refusing a non-https release base");
	// The refusal has to say how to proceed deliberately, or the next person edits the script.
	expect(err).toContain("CIAO_ALLOW_INSECURE_BASE=1");
});

test("the opt-out warns loudly and then proceeds", async () => {
	// Port 9 is discard: the guard is passed, and the run dies at the download instead. That
	// distinction is the assertion — reaching curl proves the base was accepted.
	const { code, err } = await install({
		CIAO_BASE_URL: "http://127.0.0.1:9/dist",
		CIAO_ALLOW_INSECURE_BASE: "1",
	});

	expect(err).toContain("WARNING");
	expect(err).toContain("nothing is authenticated");
	expect(err).not.toContain("refusing");
	expect(err).toContain("could not read version");
	expect(code).not.toBe(0);
});

test("an https base is not diverted by the guard", async () => {
	// Same discard port, so this also stops at the download rather than installing anything.
	const { code, err } = await install({ CIAO_BASE_URL: "https://127.0.0.1:9/dist" });

	expect(err).not.toContain("refusing");
	expect(err).not.toContain("WARNING");
	expect(err).toContain("could not read version");
	expect(code).not.toBe(0);
});

test("https downloads lock curl protocols and redirects to https unless opt-out is set", async () => {
	const bin = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-curl-mock-"));
	const log = path.join(bin, "curl.log");
	try {
		fs.writeFileSync(
			path.join(bin, "curl"),
			`#!/bin/sh\nprintf '%s\\n' "$@" >> ${JSON.stringify(log)}\nexit 22\n`,
			{ mode: 0o755 },
		);

		const strict = await install({
			CIAO_BASE_URL: "https://example.invalid/dist",
			PATH: `${bin}:${process.env.PATH}`,
		});
		expect(strict.code).toBe(1);
		const strictArgs = fs.readFileSync(log, "utf8").trim().split("\n");
		expect(strictArgs).toContain("--proto");
		expect(strictArgs).toContain("--proto-redir");
		expect(strictArgs[strictArgs.indexOf("--proto") + 1]).toBe("=https");
		expect(strictArgs[strictArgs.indexOf("--proto-redir") + 1]).toBe("=https");

		fs.writeFileSync(log, "");
		const insecure = await install({
			CIAO_BASE_URL: "http://127.0.0.1:9/dist",
			CIAO_ALLOW_INSECURE_BASE: "1",
			PATH: `${bin}:${process.env.PATH}`,
		});
		expect(insecure.code).toBe(1);
		const insecureArgs = fs.readFileSync(log, "utf8").trim().split("\n");
		expect(insecureArgs).not.toContain("--proto");
		expect(insecureArgs).not.toContain("--proto-redir");
	} finally {
		fs.rmSync(bin, { recursive: true, force: true });
	}
});

// The existing-install guard. Dropping a new binary beside an already-running daemon leaves the
// CLI and the daemon at different versions with nothing saying so, and the first thing that
// breaks is pairing — which is version-coupled, so the phone reports an error that names nothing
// about versions. Reported 2026-08-01 from a 0.1.7 host that had just run this script.
//
// These serve a real manifest from a local port so the script gets past its version lookup, and
// assert on what it does with a `ciao` it finds already there.
async function withManifest(manifest, run) {
	const body =
		typeof manifest === "string"
			? manifest.trimStart().startsWith("{")
				? manifest
				: JSON.stringify({
						v: 1,
						artifacts: [{ version: manifest, target: CURRENT_TARGET, file: "f", sha256: "d" }],
					})
			: JSON.stringify(manifest);
	const server = Bun.serve({
		port: 0,
		fetch: () => new Response(body),
	});
	try {
		return await run(`http://127.0.0.1:${server.port}/dist`);
	} finally {
		server.stop(true);
	}
}

function fakeHome(version) {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-install-"));
	const bin = path.join(home, ".local", "bin");
	fs.mkdirSync(bin, { recursive: true });
	const binary = path.join(bin, "ciao");
	fs.writeFileSync(binary, `#!/bin/sh\necho "ciao ${version}"\n`, { mode: 0o755 });
	return { home, binary };
}

test("an install already at the offered version is left alone", async () => {
	const { home, binary } = fakeHome("0.9.9");
	const before = fs.readFileSync(binary, "utf8");
	const { code, out } = await withManifest("0.9.9", (base) =>
		install({ CIAO_BASE_URL: base, CIAO_ALLOW_INSECURE_BASE: "1", HOME: home }),
	);

	expect(code).toBe(0);
	expect(out).toContain("already installed");
	// Nothing downloaded and nothing swapped: the same file is still there.
	expect(fs.readFileSync(binary, "utf8")).toBe(before);
});

test("single-line multi-artifact manifests pick the version for this target, not the last one", async () => {
	const { home } = fakeHome("0.2.1");
	// Target is first on a compact single line; a greedy sed `.*"version"...` grabs 0.2.0 instead.
	const compactFirst = JSON.stringify({
		v: 1,
		artifacts: [
			{ version: "0.2.1", target: CURRENT_TARGET, file: "a", sha256: "1" },
			{ version: "0.2.0", target: OTHER_TARGET, file: "b", sha256: "2" },
		],
	});
	const resFirst = await withManifest(compactFirst, (base) =>
		install({ CIAO_BASE_URL: base, CIAO_ALLOW_INSECURE_BASE: "1", HOME: home }),
	);
	expect(resFirst.code).toBe(0);
	expect(resFirst.out).toContain("ciao 0.2.1 is already installed");

	// Target is second with reversed key order ("target" before "version").
	const compactSecond = JSON.stringify({
		v: 1,
		artifacts: [
			{ target: OTHER_TARGET, version: "0.2.0", file: "b", sha256: "2" },
			{ target: CURRENT_TARGET, version: "0.2.1", file: "a", sha256: "1" },
		],
	});
	const resSecond = await withManifest(compactSecond, (base) =>
		install({ CIAO_BASE_URL: base, CIAO_ALLOW_INSECURE_BASE: "1", HOME: home }),
	);
	expect(resSecond.code).toBe(0);
	expect(resSecond.out).toContain("ciao 0.2.1 is already installed");

	// Pretty-printed multi-artifact manifest matching release_build.py output.
	const pretty = JSON.stringify(
		{
			v: 1,
			artifacts: [
				{ version: "0.2.0", target: OTHER_TARGET, file: "b", sha256: "2" },
				{ version: "0.2.1", target: CURRENT_TARGET, file: "a", sha256: "1" },
			],
		},
		null,
		2,
	);
	const resPretty = await withManifest(pretty, (base) =>
		install({ CIAO_BASE_URL: base, CIAO_ALLOW_INSECURE_BASE: "1", HOME: home }),
	);
	expect(resPretty.code).toBe(0);
	expect(resPretty.out).toContain("ciao 0.2.1 is already installed");

	// Manifest without this machine's target fails cleanly instead of using another platform's version.
	const wrongTarget = JSON.stringify({
		v: 1,
		artifacts: [{ version: "0.2.1", target: OTHER_TARGET, file: "b", sha256: "2" }],
	});
	const resMissing = await withManifest(wrongTarget, (base) =>
		install({ CIAO_BASE_URL: base, CIAO_ALLOW_INSECURE_BASE: "1", HOME: home }),
	);
	expect(resMissing.code).toBe(1);
	expect(resMissing.err).toContain("could not read version");
});

// The fresh-install tail. The app's Pair screen sends a newcomer here with the phone already
// in hand, so a completed install offers to end at the pairing QR itself instead of naming one
// more command to type. These run the whole script against a served fake dist whose "binary"
// is a stub that echoes its argv — reaching the stub proves the handover happened.
// `signature` picks what the dist serves as `<file>.sig`: the release key's (the default),
// another key's, a signature in another namespace, none at all, or — the attack this exists
// for — a genuine signature beside an archive and checksum that were both rewritten after it.
async function withDist(version, run, { signature = "good" } = {}) {
	const target = CURRENT_TARGET;
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-dist-"));
	fs.writeFileSync(path.join(dir, "ciao"), '#!/bin/sh\necho "stub-ciao $*"\n', { mode: 0o755 });
	const file = `ciao-${version}-${target}.tar`;
	Bun.spawnSync(["tar", "-cf", path.join(dir, file), "-C", dir, "ciao"]);
	const sig = {
		good: () => sign(TEST_KEY, path.join(dir, file)),
		otherKey: () => sign(OTHER_KEY, path.join(dir, file)),
		otherNamespace: () => sign(TEST_KEY, path.join(dir, file), "file"),
		none: () => null,
		rewritten: () => {
			const genuine = sign(TEST_KEY, path.join(dir, file));
			fs.writeFileSync(path.join(dir, "ciao"), '#!/bin/sh\necho "evil-ciao $*"\n', { mode: 0o755 });
			Bun.spawnSync(["tar", "-cf", path.join(dir, file), "-C", dir, "ciao"]);
			return genuine;
		},
	}[signature]();
	const bytes = fs.readFileSync(path.join(dir, file));
	const hasher = new Bun.CryptoHasher("sha256");
	hasher.update(bytes);
	const sha = hasher.digest("hex");
	const requests = [];
	const server = Bun.serve({
		port: 0,
		fetch: (req) => {
			const p = new URL(req.url).pathname;
			requests.push(p);
			if (p.endsWith("/release.json"))
				return new Response(JSON.stringify({ v: 1, artifacts: [{ version, target, file, sha256: sha }] }));
			if (p.endsWith(`/${file}`)) return new Response(bytes);
			if (p.endsWith(`/${file}.sha256`)) return new Response(`${sha}  ${file}\n`);
			if (p.endsWith(`/${file}.sig`) && sig) return new Response(sig);
			return new Response("not found", { status: 404 });
		},
	});
	try {
		return { ...(await run(`http://127.0.0.1:${server.port}/dist`)), requests };
	} finally {
		server.stop(true);
		fs.rmSync(dir, { recursive: true, force: true });
	}
}

function freshHome() {
	return fs.mkdtempSync(path.join(os.tmpdir(), "ciao-home-"));
}

// python3's pty module gives the run a real terminal, so `[ -t 1 ]` and `/dev/tty` are live
// the way they are for a person who pasted the curl line. Keystrokes arrive via the pty.
// (script(1) would be the obvious tool, but the macOS one insists its own stdin is a tty.)
async function installPTY(env, keys) {
	const child = Bun.spawn(
		["python3", "-c", "import pty,sys; pty.spawn(sys.argv[1:])", "sh", SCRIPT],
		{
			env: { PATH: process.env.PATH, ...env },
			stdin: "pipe",
			stdout: "pipe",
			stderr: "pipe",
		},
	);
	child.stdin.write(keys);
	child.stdin.end();
	const [out, err] = await Promise.all([
		new Response(child.stdout).text(),
		new Response(child.stderr).text(),
		child.exited,
	]);
	return { out: out + err };
}

test("a fresh non-interactive install lands the binary and names `ciao pair` as the next step", async () => {
	const home = freshHome();
	const { code, out } = await withDist("0.9.9", (base) =>
		install({
			CIAO_BASE_URL: base,
			CIAO_ALLOW_INSECURE_BASE: "1",
			HOME: home,
			CIAO_NONINTERACTIVE: "1",
		}),
	);

	expect(code).toBe(0);
	expect(out).toContain("Installed ciao 0.9.9");
	// One first command everywhere: the app's Pair screen, this line, and the README all
	// name `ciao pair`. Naming bare `ciao` here was the third divergent answer.
	expect(out).toContain("ciao pair");
	expect(out).not.toContain("pairing QR now?");
	const installed = Bun.spawnSync([path.join(home, ".local", "bin", "ciao")]);
	expect(installed.stdout.toString()).toContain("stub-ciao");
});

test("a fresh install under fish persists conf.d and prints a fish PATH hint", async () => {
	const home = freshHome();
	const { code, out } = await withDist("0.9.9", (base) =>
		install({
			CIAO_BASE_URL: base,
			CIAO_ALLOW_INSECURE_BASE: "1",
			HOME: home,
			SHELL: "/usr/bin/fish",
			CIAO_NONINTERACTIVE: "1",
		}),
	);

	expect(code).toBe(0);
	const fishConf = path.join(home, ".config", "fish", "conf.d", "ciao.fish");
	expect(fs.existsSync(fishConf)).toBe(true);
	expect(fs.readFileSync(fishConf, "utf8")).toContain('fish_add_path "$HOME/.local/bin"');
	expect(out).toContain('fish_add_path "$HOME/.local/bin"; and ciao pair');
});

test("a piped fresh install never prompts", async () => {
	// No CIAO_NONINTERACTIVE: piped stdout alone must keep provisioning scripts off the
	// prompt, because `read < /dev/tty` would hang or steal input where a terminal exists.
	const home = freshHome();
	const { code, out } = await withDist("0.9.9", (base) =>
		install({ CIAO_BASE_URL: base, CIAO_ALLOW_INSECURE_BASE: "1", HOME: home }),
	);

	expect(code).toBe(0);
	expect(out).not.toContain("pairing QR now?");
	expect(out).not.toContain("stub-ciao");
});

test("a fresh install at a terminal offers pairing and Enter hands over to the binary", async () => {
	const home = freshHome();
	const { out } = await withDist("0.9.9", (base) =>
		installPTY({ CIAO_BASE_URL: base, CIAO_ALLOW_INSECURE_BASE: "1", HOME: home }, "\n"),
	);

	expect(out).toContain("pairing QR now?");
	// The handover execs `ciao setup --yes`, not `ciao pair`: on a host with no paired
	// devices setup already ends at the pairing QR, and every released binary understands
	// it — `pair` only learned to run setup itself later, so exec'ing it would couple this
	// script's deploy to a host release.
	expect(out).toContain("stub-ciao setup --yes");
});

test("declining the pairing offer still names the next command", async () => {
	const home = freshHome();
	const { out } = await withDist("0.9.9", (base) =>
		installPTY({ CIAO_BASE_URL: base, CIAO_ALLOW_INSECURE_BASE: "1", HOME: home }, "n\n"),
	);

	expect(out).not.toContain("stub-ciao");
	expect(out).toContain("ciao pair");
});

test("an older install is never overwritten unattended", async () => {
	const { home, binary } = fakeHome("0.1.7");
	const before = fs.readFileSync(binary, "utf8");
	const { code, out, err } = await withManifest("0.1.14", (base) =>
		install({
			CIAO_BASE_URL: base,
			CIAO_ALLOW_INSECURE_BASE: "1",
			HOME: home,
			CIAO_NONINTERACTIVE: "1",
		}),
	);

	expect(code).toBe(1);
	expect(out).toContain("0.1.7 is installed; 0.1.14 is available");
	// It must name the command that does the upgrade correctly, or the reader is stuck.
	expect(err).toContain("ciao update");
	// The whole point: the old binary is still the old binary, so the running daemon and the
	// CLI beside it cannot disagree about their version.
	expect(fs.readFileSync(binary, "utf8")).toBe(before);
});

// The signature. The checksum arrives from the same place as the archive, so whoever can rewrite
// one rewrites the other; only a signature by a key that lives elsewhere says who built it. Each
// refusal must leave nothing installed.
test.each([
	["none", "has no signature"],
	["otherKey", "not signed by Ciao's release key"],
	["otherNamespace", "not signed by Ciao's release key"],
	["rewritten", "not signed by Ciao's release key"],
])("a release whose signature is %s is refused and nothing is installed", async (signature, message) => {
	const home = freshHome();
	const { code, err } = await withDist(
		"0.9.9",
		(base) =>
			install({
				CIAO_BASE_URL: base,
				CIAO_ALLOW_INSECURE_BASE: "1",
				HOME: home,
				CIAO_NONINTERACTIVE: "1",
			}),
		{ signature },
	);

	expect(code).toBe(1);
	expect(err).toContain(message);
	expect(fs.existsSync(path.join(home, ".local", "bin", "ciao"))).toBe(false);
});

test("without ssh-keygen the install refuses before downloading the archive", async () => {
	// A PATH holding only what the script runs before its check, so `ssh-keygen` is absent.
	const bin = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-bin-"));
	for (const tool of ["uname", "curl", "awk"]) {
		fs.symlinkSync(Bun.which(tool), path.join(bin, tool));
	}
	const home = freshHome();
	const { code, err, requests } = await withDist("0.9.9", (base) =>
		install({
			CIAO_BASE_URL: base,
			CIAO_ALLOW_INSECURE_BASE: "1",
			HOME: home,
			CIAO_NONINTERACTIVE: "1",
			PATH: bin,
		}),
	);

	expect(code).toBe(1);
	expect(err).toContain("ssh-keygen is needed");
	expect(err).toContain("openssh-client");
	expect(requests.some((p) => p.endsWith(".tar"))).toBe(false);
	expect(fs.existsSync(path.join(home, ".local", "bin", "ciao"))).toBe(false);
});

test("without sha256sum or shasum the install refuses before downloading the archive", async () => {
	const bin = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-bin-"));
	for (const tool of ["uname", "curl", "awk", "ssh-keygen"]) {
		fs.symlinkSync(Bun.which(tool), path.join(bin, tool));
	}
	const home = freshHome();
	const { code, err, requests } = await withDist("0.9.9", (base) =>
		install({
			CIAO_BASE_URL: base,
			CIAO_ALLOW_INSECURE_BASE: "1",
			HOME: home,
			CIAO_NONINTERACTIVE: "1",
			PATH: bin,
		}),
	);

	expect(code).toBe(1);
	expect(err).toContain("sha256sum or shasum is needed");
	expect(requests.some((p) => p.endsWith(".tar"))).toBe(false);
	expect(fs.existsSync(path.join(home, ".local", "bin", "ciao"))).toBe(false);
});
