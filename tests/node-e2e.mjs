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
  DEFAULT_SECURITY_LEVELS,
  DictationApiError,
  PROCESSING_FEATURES,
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
  assert.deepEqual(direct.securityLevels, [...DEFAULT_SECURITY_LEVELS]);
  assert.deepEqual(direct.securityLevels, ['online', 'offline']);
  direct.close();

  const b = await Consumer.connect(
    { id: 'node-b', name: 'Node B' },
    { endpoint, features: [...CORE_FEATURES] },
  );
  connections.push(b);
  assert.equal(b.protocolMinor, PROTOCOL_MINOR);
  assert.deepEqual(b.securityLevels, ['online', 'offline']);
  for (const feat of CORE_FEATURES) {
    assert.equal(b.hasFeature(feat), true, `consumer missing feature ${feat}`);
  }

  const p = await Provider.connect('Node dictation provider', {
    endpoint,
    features: [...CORE_FEATURES],
  });
  connections.push(p);
  assert.equal(p.role, 'capture');
  assert.equal(p.protocolMinor, PROTOCOL_MINOR);
  assert.deepEqual(p.securityLevels, ['online', 'offline']);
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
    assert.equal(offer1.security_level, 'online');

    const initialContext = {
      field_kind: 'comment',
      language: 'markdown',
      location: 'Thread: dictation',
      title: 'DDP 0.1 Protocol Revision',
      summary: 'Structured context and live transcript edits.',
      before_cursor: 'Hello ',
      selected: '',
      after_cursor: '',
      items: [
        {
          kind: 'conversation_turn',
          role: 'assistant',
          text: 'The Broker enforces at most one capturing session at a time.',
        },
        {
          kind: 'quoted_excerpt',
          role: 'assistant',
          label: 'Quoted passage',
          text: 'at most one capturing session at a time',
        },
      ],
      vocabulary: ['DictationContext', 'LiveTranscriptEdit'],
    };
    const snap1 = await b.accept(session1, initialContext);
    assert.equal(snap1.session, session1);
    assert.equal(snap1.security_level, 'online');
    assert.equal(snap1.status.phase, 'capturing');
    assert.equal(snap1.status.stalled, false);

    const ready1 = await p.nextEvent(3000);
    assert.equal(ready1?.event, 'target_updated');
    assert.equal(ready1.captured, true);
    assert.equal(ready1.target?.id, 'node-b');
    assert.equal('process_id' in (ready1.target ?? {}), false);
    assert.equal(ready1.context?.field_kind, 'comment');
    assert.equal(ready1.context?.title, 'DDP 0.1 Protocol Revision');
    assert.equal(ready1.context?.summary, 'Structured context and live transcript edits.');
    assert.equal(ready1.context?.before_cursor, 'Hello ');
    assert.deepEqual(ready1.context?.items, initialContext.items);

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

    await b.liveTranscriptEdit(session1, {
      edit_revision: 1,
      base_revision: 1,
      text: 'node edited',
    });
    const editEv = await p.nextEvent(3000);
    assert.equal(editEv?.event, 'live_transcript_edit');
    assert.equal(editEv.session, session1);
    assert.deepEqual(editEv.edit, {
      edit_revision: 1,
      base_revision: 1,
      text: 'node edited',
    });

    await p.liveTranscript(session1, {
      revision: 2,
      stable: 'node edited ',
      tentative: 'live',
      acked_edit_revision: 1,
    });
    const liveAckEv = await b.nextEvent(3000);
    assert.equal(liveAckEv?.event, 'live_transcript');
    assert.deepEqual(liveAckEv.transcript, {
      revision: 2,
      stable: 'node edited ',
      tentative: 'live',
      acked_edit_revision: 1,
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
      language: 'typescript',
      location: 'main.ts',
      title: 'Node bindings',
      summary: 'Updating consumer and provider helpers.',
      items: [
        {
          kind: 'reference',
          label: 'Method',
          text: 'liveTranscriptEdit',
        },
      ],
      vocabulary: ['DDP'],
    });
    const ctxEv = await p.nextEvent(3000);
    assert.equal(ctxEv?.event, 'context');
    assert.equal(ctxEv.session, session1);
    assert.equal(ctxEv.context?.field_kind, 'code');
    assert.equal(ctxEv.context?.title, 'Node bindings');
    assert.equal(ctxEv.context?.items?.length, 1);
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

    await p.complete(session1, {
      text: 'node edited native binding',
      submit: true,
      acked_edit_revision: 1,
    });
    const txEv = await b.nextEvent(3000);
    assert.equal(txEv?.event, 'transcript');
    assert.deepEqual(txEv.transcript, {
      text: 'node edited native binding',
      submit: true,
      acked_edit_revision: 1,
    });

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
    assert.equal(claimed.security_level, 'online');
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

    // Flow 3: Separate Provider.connectProcessor(...) post-processing stage and postProcess: false opt-out.
    const processor = await Provider.connectProcessor('Node LLM processor', {
      endpoint,
      features: [...PROCESSING_FEATURES],
    });
    connections.push(processor);
    assert.equal(processor.role, 'processor');
    assert.equal(processor.protocolMinor, PROTOCOL_MINOR);
    assert.deepEqual(processor.securityLevels, ['online', 'offline']);
    for (const feat of PROCESSING_FEATURES) {
      assert.equal(processor.hasFeature(feat), true, `processor missing feature ${feat}`);
    }
    assert.equal(processor.hasFeature('visualization'), false);
    assert.equal(processor.hasFeature('end_intent'), false);

    const session3 = await p.begin();
    const offer3 = await b.nextEvent(3000);
    assert.equal(offer3?.event, 'offer');
    assert.equal(offer3.session, session3);

    const procContext = {
      field_kind: 'comment',
      title: 'DDP 0.1 Processor Stage',
      summary: 'Refine raw ASR output using structured context and user edits.',
      items: [
        {
          kind: 'conversation_turn',
          role: 'assistant',
          text: 'Processors refine transcripts in Processing.',
        },
        {
          kind: 'quoted_excerpt',
          role: 'assistant',
          label: 'Quoted passage',
          text: 'refine transcripts',
        },
      ],
    };
    const snap3 = await b.accept(session3, procContext);
    assert.equal(snap3.session, session3);

    const target3 = await p.nextEvent(3000);
    assert.equal(target3?.event, 'target_updated');
    assert.equal(target3.captured, true);

    await p.liveTranscript(session3, {
      revision: 1,
      stable: 'raw ',
      tentative: 'rfc draft',
    });
    const live3 = await b.nextEvent(3000);
    assert.equal(live3?.event, 'live_transcript');
    assert.equal(live3.transcript.revision, 1);

    await b.liveTranscriptEdit(session3, {
      edit_revision: 1,
      base_revision: 1,
      text: 'raw RFC-Draft',
    });
    const pEdit3 = await p.nextEvent(3000);
    assert.equal(pEdit3?.event, 'live_transcript_edit');
    assert.equal(pEdit3.edit.edit_revision, 1);

    await p.complete(session3, { text: 'raw rfc draft', submit: false });

    const procStatusEv = await b.nextEvent(3000);
    assert.equal(procStatusEv?.event, 'status');
    assert.equal(procStatusEv.session, session3);
    assert.equal(procStatusEv.status.phase, 'processing');
    assert.equal(procStatusEv.status.state, 'ok');
    assert.equal(procStatusEv.status.stalled, false);
    assert.equal(procStatusEv.status.code, 'formatting');

    const procEv = await processor.nextEvent(3000);
    assert.equal(procEv?.event, 'process_session');
    assert.equal(procEv.session, session3);
    assert.deepEqual(procEv.transcript, { text: 'raw rfc draft', submit: false });
    assert.equal(procEv.last_revision, 1);
    assert.equal(procEv.captured, true);
    assert.equal(procEv.target?.id, 'node-b');
    assert.equal(procEv.context?.title, 'DDP 0.1 Processor Stage');
    assert.deepEqual(procEv.context?.items, procContext.items);
    assert.deepEqual(procEv.latest_edit, {
      edit_revision: 1,
      base_revision: 1,
      text: 'raw RFC-Draft',
    });
    for (const feat of PROCESSING_FEATURES) {
      assert.equal(procEv.features.includes(feat), true);
    }

    await processor.liveTranscript(session3, {
      revision: procEv.last_revision + 1,
      stable: 'Refined RFC-Draft',
      tentative: '.',
      acked_edit_revision: 1,
    });
    const procLiveEv = await b.nextEvent(3000);
    assert.equal(procLiveEv?.event, 'live_transcript');
    assert.deepEqual(procLiveEv.transcript, {
      revision: 2,
      stable: 'Refined RFC-Draft',
      tentative: '.',
      acked_edit_revision: 1,
    });

    await processor.complete(session3, {
      text: 'Refined RFC-Draft.',
      submit: true,
      acked_edit_revision: 1,
    });
    const procTxEv = await b.nextEvent(3000);
    assert.equal(procTxEv?.event, 'transcript');
    assert.deepEqual(procTxEv.transcript, {
      text: 'Refined RFC-Draft.',
      submit: true,
      acked_edit_revision: 1,
    });

    await b.ack(session3, true);
    const procFinEv = await p.nextEvent(3000);
    assert.equal(procFinEv?.event, 'finished');
    assert.equal(procFinEv.session, session3);
    assert.equal(procFinEv.applied, true);

    // Verify complete(..., { postProcess: false }) bypasses connected processor stages.
    const start4Promise = b.start();
    const start4Ev = await p.nextEvent(3000);
    assert.equal(start4Ev?.event, 'start_session');
    await p.startResult(start4Ev.session, true);
    const snap4 = await start4Promise;
    assert.equal(snap4.session, start4Ev.session);

    await p.complete(
      snap4.session,
      { text: 'already polished', submit: false },
      { postProcess: false },
    );
    const tx4 = await b.nextEvent(3000);
    assert.equal(tx4?.event, 'transcript');
    assert.deepEqual(tx4.transcript, { text: 'already polished', submit: false });

    await b.ack(snap4.session, true);
    const fin4 = await p.nextEvent(3000);
    assert.equal(fin4?.event, 'finished');
    assert.equal(fin4.session, snap4.session);
    assert.equal(fin4.applied, true);
    assert.equal(await processor.nextEvent(50), null);

    // Flow 4: Broker-managed Provider security levels, proactive begin rejection +
    // automatic security_switch, and reactive decline(minSecurity) + security_switch.
    processor.close();
    await sendControl(controlSock, {
      op: 'set_provider_security',
      provider: 'Node dictation provider',
      security: 'online',
    });
    await sendControl(controlSock, {
      op: 'set_provider_security',
      provider: 'Node offline provider',
      security: 'offline',
    });

    const pOffline = await Provider.connect('Node offline provider', {
      endpoint,
      features: [...CORE_FEATURES],
    });
    connections.push(pOffline);
    assert.deepEqual(pOffline.securityLevels, ['online', 'offline']);

    await sendControl(controlSock, { op: 'focus', pid: process.pid, app: null });

    // 4a. Proactive begin rejection (insufficient_security) + automatic security_switch
    // on offline provider after consumer.setSecurity('offline').
    await b.setSecurity('offline');
    await assert.rejects(
      () => p.begin(),
      (err) => {
        assert.equal(isDictationApiError(err), true);
        assert.equal(err.code, 'insufficient_security');
        return true;
      },
    );

    const switchStart1 = await pOffline.nextEvent(3000);
    assert.equal(switchStart1?.event, 'start_session');
    assert.equal(switchStart1.captured, false);
    assert.equal(switchStart1.reason, 'security_switch');
    assert.deepEqual(switchStart1.features, []);
    await pOffline.startResult(switchStart1.session, true);

    const offerSec1 = await b.nextEvent(3000);
    assert.equal(offerSec1?.event, 'offer');
    assert.equal(offerSec1.session, switchStart1.session);
    assert.equal(offerSec1.provider, 'Node offline provider');
    assert.equal(offerSec1.security_level, 'offline');

    const snapSec1 = await b.accept(switchStart1.session);
    assert.equal(snapSec1.session, switchStart1.session);
    assert.equal(snapSec1.provider, 'Node offline provider');
    assert.equal(snapSec1.security_level, 'offline');

    const targetSec1 = await pOffline.nextEvent(3000);
    assert.equal(targetSec1?.event, 'target_updated');
    assert.equal(targetSec1.captured, true);

    await pOffline.complete(switchStart1.session, {
      text: 'offline proactive dictation',
      submit: false,
    });
    const txSec1 = await b.nextEvent(3000);
    assert.equal(txSec1?.event, 'transcript');
    assert.deepEqual(txSec1.transcript, {
      text: 'offline proactive dictation',
      submit: false,
    });
    await b.ack(switchStart1.session, true);
    const finSec1 = await pOffline.nextEvent(3000);
    assert.equal(finSec1?.event, 'finished');
    assert.equal(finSec1.session, switchStart1.session);
    assert.equal(finSec1.applied, true);

    // Clear standing min_security so online begin succeeds again.
    await b.setSecurity(null);

    // 4b. Reactive decline(session, { minSecurity: 'offline' }) aborts online provider
    // with ended(code: 'insufficient_security') and switches to offline provider.
    const sessionOnline = await p.begin();
    const offerOnline = await b.nextEvent(3000);
    assert.equal(offerOnline?.event, 'offer');
    assert.equal(offerOnline.session, sessionOnline);
    assert.equal(offerOnline.provider, 'Node dictation provider');
    assert.equal(offerOnline.security_level, 'online');

    await b.decline(sessionOnline, { minSecurity: 'offline' });

    const onlineEnded = await p.nextEvent(3000);
    assert.equal(onlineEnded?.event, 'ended');
    assert.equal(onlineEnded.session, sessionOnline);
    assert.equal(onlineEnded.code, 'insufficient_security');

    const switchStart2 = await pOffline.nextEvent(3000);
    assert.equal(switchStart2?.event, 'start_session');
    assert.equal(switchStart2.captured, false);
    assert.equal(switchStart2.reason, 'security_switch');
    assert.deepEqual(switchStart2.features, []);
    assert.notEqual(switchStart2.session, sessionOnline);
    await pOffline.startResult(switchStart2.session, true);

    const offerSec2 = await b.nextEvent(3000);
    assert.equal(offerSec2?.event, 'offer');
    assert.equal(offerSec2.session, switchStart2.session);
    assert.equal(offerSec2.provider, 'Node offline provider');
    assert.equal(offerSec2.security_level, 'offline');

    const snapSec2 = await b.accept(switchStart2.session);
    assert.equal(snapSec2.session, switchStart2.session);
    assert.equal(snapSec2.provider, 'Node offline provider');
    assert.equal(snapSec2.security_level, 'offline');

    const targetSec2 = await pOffline.nextEvent(3000);
    assert.equal(targetSec2?.event, 'target_updated');
    assert.equal(targetSec2.captured, true);

    await pOffline.complete(switchStart2.session, {
      text: 'offline reactive dictation',
      submit: false,
    });
    const txSec2 = await b.nextEvent(3000);
    assert.equal(txSec2?.event, 'transcript');
    assert.deepEqual(txSec2.transcript, {
      text: 'offline reactive dictation',
      submit: false,
    });
    await b.ack(switchStart2.session, true);
    const finSec2 = await pOffline.nextEvent(3000);
    assert.equal(finSec2?.event, 'finished');
    assert.equal(finSec2.session, switchStart2.session);
    assert.equal(finSec2.applied, true);

    // 4c. start(..., { minSecurity: 'offline' }) selects offline provider and
    // Consumer.connect(..., { minSecurity: 'offline' }) negotiates securityLevels.
    const startSecPromise = b.start(null, { minSecurity: 'offline' });
    const startSecEv = await pOffline.nextEvent(3000);
    assert.equal(startSecEv?.event, 'start_session');
    assert.equal(startSecEv.captured, true);
    assert.equal(startSecEv.reason, 'consumer_start');
    await pOffline.startResult(startSecEv.session, true);
    const snapSec3 = await startSecPromise;
    assert.equal(snapSec3.session, startSecEv.session);
    assert.equal(snapSec3.provider, 'Node offline provider');
    assert.equal(snapSec3.security_level, 'offline');
    await b.cancel(snapSec3.session, 'user_cancelled');
    const endSec3 = await pOffline.nextEvent(3000);
    assert.equal(endSec3?.event, 'ended');
    assert.equal(endSec3.session, snapSec3.session);
    assert.equal(endSec3.code, 'user_cancelled');

    const secConsumer = await Consumer.connect(
      { id: 'node-sec', name: 'Node Secure' },
      { endpoint, minSecurity: 'offline' },
    );
    assert.deepEqual(secConsumer.securityLevels, ['online', 'offline']);
    secConsumer.close();

    await sendControl(controlSock, { op: 'policy_reset' });
  } else {
    // Windows: test uncaptured Provider session lifecycle and processor handshake when Unix control socket is absent.
    const session = await p.begin();
    const targetEv = await p.nextEvent(3000);
    assert.equal(targetEv?.event, 'target_updated');
    assert.equal(targetEv.captured, false);
    await p.status(session, { phase: 'capturing', state: 'ok' });
    await p.heartbeat(session);
    await p.cancel(session, 'user_cancelled');

    const processor = await Provider.connectProcessor('Node LLM processor', {
      endpoint,
      features: [...PROCESSING_FEATURES],
    });
    connections.push(processor);
    assert.equal(processor.role, 'processor');
    assert.deepEqual(processor.securityLevels, ['online', 'offline']);
    for (const feat of PROCESSING_FEATURES) {
      assert.equal(processor.hasFeature(feat), true);
    }
  }

  console.log('Node/Electron Node-API DDP 0.1 E2E passed');
} finally {
  if (helperA) await helperA.stop();
  for (const conn of connections) conn.close();
  child.kill();
  await new Promise((resolve) => child.once('exit', resolve));
  await rm(home, { recursive: true, force: true });
}
