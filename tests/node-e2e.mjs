import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import {
  CORE_FEATURES,
  Consumer,
  DictationApiError,
  PROTOCOL_MINOR,
  Provider,
  isDictationApiError,
} from '../bindings/node/dist/src-js/index.js';

if (process.argv[2] === '--helper-consumer') {
  const endpoint = process.argv[3];
  const consumer = await Consumer.connect(
    { id: 'node-a', name: 'Node A' },
    { endpoint, features: [...CORE_FEATURES] },
  );
  process.stdout.write(`${JSON.stringify({ ready: true, pid: process.pid })}\n`);
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  try {
    for await (const line of rl) {
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      try {
        let result = null;
        if (msg.cmd === 'nextEvent') {
          result = await consumer.nextEvent(msg.timeoutMs ?? 3000);
        } else if (msg.cmd === 'accept') {
          result = await consumer.accept(msg.session, msg.context);
        } else if (msg.cmd === 'close') {
          consumer.close();
          process.stdout.write(`${JSON.stringify({ ok: true })}\n`);
          break;
        } else {
          throw new Error(`unknown helper cmd: ${msg.cmd}`);
        }
        process.stdout.write(`${JSON.stringify({ ok: true, result })}\n`);
      } catch (err) {
        process.stdout.write(
          `${JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) })}\n`,
        );
      }
    }
  } finally {
    consumer.close();
  }
  process.exit(0);
}

function sendControl(controlSock, cmd) {
  return new Promise((resolve, reject) => {
    const sock = createConnection(controlSock);
    let buf = '';
    sock.setEncoding('utf8');
    sock.on('error', reject);
    sock.on('connect', () => {
      sock.write(`${JSON.stringify(cmd)}\n`);
    });
    sock.on('data', (chunk) => {
      buf += chunk;
      const nl = buf.indexOf('\n');
      if (nl !== -1) {
        const line = buf.slice(0, nl);
        sock.end();
        try {
          const parsed = JSON.parse(line);
          if (parsed.ok) resolve(parsed);
          else reject(new Error(`control command failed: ${line}`));
        } catch (err) {
          reject(err);
        }
      }
    });
  });
}

async function waitForFile(path, child, label) {
  for (let tries = 0; ; tries++) {
    if (child.exitCode !== null) {
      throw new Error(`dictation-broker exited early with code ${child.exitCode}`);
    }
    try {
      await stat(path);
      return;
    } catch (err) {
      if (tries > 250) {
        throw new Error(`Timed out waiting for ${label} (${path}): ${err}`);
      }
      await new Promise((r) => setTimeout(r, 20));
    }
  }
}

function startHelperConsumer(endpoint) {
  const scriptPath = fileURLToPath(import.meta.url);
  const child = spawn(process.execPath, [scriptPath, '--helper-consumer', endpoint], {
    stdio: ['pipe', 'pipe', 'inherit'],
  });
  const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const lines = [];
  const waiters = [];
  rl.on('line', (line) => {
    if (waiters.length > 0) {
      waiters.shift()(line);
    } else {
      lines.push(line);
    }
  });
  function nextLine() {
    if (lines.length > 0) return Promise.resolve(lines.shift());
    return new Promise((resolve, reject) => {
      const onExit = (code) => reject(new Error(`helper exited with code ${code}`));
      child.once('exit', onExit);
      waiters.push((line) => {
        child.off('exit', onExit);
        resolve(line);
      });
    });
  }
  return {
    child,
    pid: child.pid,
    async waitReady() {
      const ready = JSON.parse(await nextLine());
      assert.equal(ready.ready, true);
    },
    async call(cmd) {
      child.stdin.write(`${JSON.stringify(cmd)}\n`);
      const resp = JSON.parse(await nextLine());
      if (!resp.ok) throw new Error(`helper error: ${resp.error}`);
      return resp.result;
    },
    async stop() {
      try {
        if (child.exitCode === null) {
          child.stdin.write(`${JSON.stringify({ cmd: 'close' })}\n`);
          child.stdin.end();
        }
      } catch {
        // Ignore broken pipe if already closed.
      }
      if (child.exitCode === null) {
        await new Promise((resolve) => {
          const timer = setTimeout(() => {
            child.kill();
            resolve();
          }, 2000);
          child.once('exit', () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
    },
  };
}

const home = await mkdtemp(join(tmpdir(), 'dictation-node-'));
const defaultExecutable = fileURLToPath(
  new URL(
    process.platform === 'win32'
      ? '../target/debug/dictation-broker.exe'
      : '../target/debug/dictation-broker',
    import.meta.url,
  ),
);
const executable = process.env.DICTATION_BROKER_EXE || defaultExecutable;
const isUnix = process.platform !== 'win32';
const controlSock = isUnix ? join(home, 'control.sock') : null;
const brokerEnv = {
  ...process.env,
  DICTATION_API_HOME: home,
  DICTATION_API_NO_NATIVE_FOCUS: '1',
  DICTATION_API_NO_DBUS: '1',
};
if (controlSock) {
  brokerEnv.DICTATION_BROKER_TEST_CONTROL_SOCK = controlSock;
}

const child = spawn(executable, ['run'], { env: brokerEnv, stdio: 'inherit' });
const connections = [];
let helperA = null;

try {
  const endpoint = join(home, 'endpoint.json');
  await waitForFile(endpoint, child, 'endpoint.json');
  if (controlSock) {
    await waitForFile(controlSock, child, 'control socket');
  }

  const ep = JSON.parse(await readFile(endpoint, 'utf8'));
  assert.equal(ep.major, 0);
  assert.ok(ep.minor >= PROTOCOL_MINOR);
  assert.ok(typeof ep.consumer === 'string' && ep.consumer.length > 0);
  assert.ok(typeof ep.provider === 'string' && ep.provider.length > 0);

  // Verify direct socketPath connection path works as well.
  const direct = await Consumer.connect(
    { id: 'node-direct', name: 'Node Direct' },
    { socketPath: ep.consumer },
  );
  assert.equal(direct.protocolMinor, PROTOCOL_MINOR);
  direct.close();

  const b = await Consumer.connect(
    { id: 'node-b', name: 'Node B' },
    { endpoint, features: [...CORE_FEATURES] },
  );
  connections.push(b);
  assert.equal(b.protocolMinor, PROTOCOL_MINOR);
  for (const feat of CORE_FEATURES) {
    assert.equal(b.hasFeature(feat), true, `consumer missing feature ${feat}`);
  }

  const p = await Provider.connect('Node dictation provider', {
    endpoint,
    features: [...CORE_FEATURES],
  });
  connections.push(p);
  assert.equal(p.protocolMinor, PROTOCOL_MINOR);
  for (const feat of CORE_FEATURES) {
    assert.equal(p.hasFeature(feat), true, `provider missing feature ${feat}`);
  }

  // Verify structured ApiError code propagation.
  await assert.rejects(
    () => b.decline('nonexistent-session'),
    (err) => {
      assert.equal(isDictationApiError(err), true);
      assert.ok(err instanceof DictationApiError);
      assert.equal(err.code, 'unknown_session');
      return true;
    },
  );

  if (controlSock) {
    // Flow 1: Full DDP 0.1 session lifecycle.
    await sendControl(controlSock, { op: 'focus', pid: process.pid, app: null });

    const session1 = await p.begin();
    const offer1 = await b.nextEvent(3000);
    assert.equal(offer1?.event, 'offer');
    assert.equal(offer1.session, session1);
    assert.equal(offer1.provider, 'Node dictation provider');

    const snap1 = await b.accept(session1, {
      field_kind: 'chat',
      before_cursor: 'Hello ',
    });
    assert.equal(snap1.session, session1);
    assert.equal(snap1.status.phase, 'capturing');
    assert.equal(snap1.status.stalled, false);

    const ready1 = await p.nextEvent(3000);
    assert.equal(ready1?.event, 'target_updated');
    assert.equal(ready1.captured, true);
    assert.equal(ready1.target?.id, 'node-b');
    assert.equal('process_id' in (ready1.target ?? {}), false);
    assert.equal(ready1.context?.field_kind, 'chat');
    assert.equal(ready1.context?.before_cursor, 'Hello ');

    await p.visualization(session1, { level: 0.8, bands: [0.2, 0.8] });
    const visEv = await b.nextEvent(3000);
    assert.equal(visEv?.event, 'visualization');
    assert.equal(visEv.frame.level, 0.8);
    assert.deepEqual(visEv.frame.bands, [0.2, 0.8]);

    await p.liveTranscript(session1, {
      revision: 1,
      stable: 'node ',
      tentative: 'live',
    });
    const liveEv = await b.nextEvent(3000);
    assert.equal(liveEv?.event, 'live_transcript');
    assert.deepEqual(liveEv.transcript, {
      revision: 1,
      stable: 'node ',
      tentative: 'live',
    });

    await p.status(session1, {
      phase: 'capturing',
      state: 'degraded',
      code: 'mic_silent',
      message: 'Check mic',
    });
    const statusEv = await b.nextEvent(3000);
    assert.equal(statusEv?.event, 'status');
    assert.equal(statusEv.status.phase, 'capturing');
    assert.equal(statusEv.status.state, 'degraded');
    assert.equal(statusEv.status.stalled, false);
    assert.equal(statusEv.status.code, 'mic_silent');

    await p.heartbeat(session1);

    await b.context(session1, {
      field_kind: 'code',
      location: 'main.ts',
      vocabulary: ['DDP'],
    });
    const ctxEv = await p.nextEvent(3000);
    assert.equal(ctxEv?.event, 'context');
    assert.equal(ctxEv.session, session1);
    assert.equal(ctxEv.context?.field_kind, 'code');
    assert.deepEqual(ctxEv.context?.vocabulary, ['DDP']);

    await b.context(session1, null);
    const clearCtxEv = await p.nextEvent(3000);
    assert.equal(clearCtxEv?.event, 'context');
    assert.equal(clearCtxEv.session, session1);
    assert.equal(clearCtxEv.context, null);

    const endPromise = b.end(session1);
    const endReq = await p.nextEvent(3000);
    assert.equal(endReq?.event, 'end_requested');
    assert.equal(endReq.session, session1);
    assert.equal(typeof endReq.request_id, 'number');
    await p.resolveEnd(session1, endReq.request_id, true);
    const endReply = await endPromise;
    assert.equal(endReply.accepted, true);

    await p.complete(session1, { text: 'node native binding', submit: true });
    const txEv = await b.nextEvent(3000);
    assert.equal(txEv?.event, 'transcript');
    assert.deepEqual(txEv.transcript, { text: 'node native binding', submit: true });

    await b.ack(session1, true);
    const finEv = await p.nextEvent(3000);
    assert.equal(finEv?.event, 'finished');
    assert.equal(finEv.session, session1);
    assert.equal(finEv.applied, true);

    // Flow 2: Cross-application query_active + claim from a distinct OS PID.
    helperA = startHelperConsumer(endpoint);
    await helperA.waitReady();

    await sendControl(controlSock, { op: 'focus', pid: helperA.pid, app: null });
    const session2 = await p.begin();
    const offer2 = await helperA.call({ cmd: 'nextEvent', timeoutMs: 3000 });
    assert.equal(offer2?.event, 'offer');
    assert.equal(offer2.session, session2);
    await helperA.call({ cmd: 'accept', session: session2 });

    const ready2 = await p.nextEvent(3000);
    assert.equal(ready2?.event, 'target_updated');
    assert.equal(ready2.captured, true);
    assert.equal(ready2.target?.id, 'node-a');

    await p.liveTranscript(session2, {
      revision: 1,
      stable: 'carried ',
      tentative: 'over',
    });
    const aLive = await helperA.call({ cmd: 'nextEvent', timeoutMs: 3000 });
    assert.equal(aLive?.event, 'live_transcript');

    await sendControl(controlSock, { op: 'focus', pid: process.pid, app: null });
    assert.equal(await b.queryActive(), true);

    await assert.rejects(
      () => b.start(),
      (err) => {
        assert.equal(isDictationApiError(err), true);
        assert.equal(err.code, 'other_dictation_active');
        return true;
      },
    );

    const claimed = await b.claim({
      field_kind: 'prompt',
      location: 'Composer',
    });
    assert.equal(claimed.session, session2);
    assert.deepEqual(claimed.latest_transcript, {
      revision: 1,
      stable: 'carried ',
      tentative: 'over',
    });

    const aTransferred = await helperA.call({ cmd: 'nextEvent', timeoutMs: 3000 });
    assert.equal(aTransferred?.event, 'ended');
    assert.equal(aTransferred.session, session2);
    assert.equal(aTransferred.code, 'transferred');

    const targetClaimed = await p.nextEvent(3000);
    assert.equal(targetClaimed?.event, 'target_updated');
    assert.equal(targetClaimed.captured, true);
    assert.equal(targetClaimed.target?.id, 'node-b');
    assert.equal(targetClaimed.context?.field_kind, 'prompt');

    await b.cancel(session2, 'user_cancelled', 'done testing');
    const pEnded = await p.nextEvent(3000);
    assert.equal(pEnded?.event, 'ended');
    assert.equal(pEnded.session, session2);
    assert.equal(pEnded.code, 'user_cancelled');
  } else {
    // Windows: test uncaptured Provider session lifecycle when Unix control socket is absent.
    const session = await p.begin();
    const targetEv = await p.nextEvent(3000);
    assert.equal(targetEv?.event, 'target_updated');
    assert.equal(targetEv.captured, false);
    await p.status(session, { phase: 'capturing', state: 'ok' });
    await p.heartbeat(session);
    await p.cancel(session, 'user_cancelled');
  }

  console.log('Node/Electron Node-API DDP 0.1 E2E passed');
} finally {
  if (helperA) await helperA.stop();
  for (const conn of connections) conn.close();
  child.kill();
  await new Promise((resolve) => child.once('exit', resolve));
  await rm(home, { recursive: true, force: true });
}
