export const MAX = 128 * 1024;

const finiteMetric = (value, minimum, maximum) => {
  if (value === null || value === undefined || value === '') return null;
  const number = Number(value);
  return Number.isFinite(number) && number >= minimum && number <= maximum ? number : null;
};

export function decodeReport(buffer) {
  if (!Buffer.isBuffer(buffer)
    || buffer.length < 65
    || !buffer.subarray(0, 4).equals(Buffer.from([78, 77, 84, 1]))
    || buffer[4] !== 1
    || buffer.readUInt32BE(5) !== buffer.length - 9
    || buffer.length > MAX + 9) {
    throw Error('Invalid binary frame');
  }

  const metrics = {};
  for (const [index, key] of ['at', 'uptime', 'total', 'used'].entries()) {
    metrics[key] = Number(buffer.readBigUInt64BE(9 + index * 8));
    if (!Number.isSafeInteger(metrics[key])) throw Error('Unsafe metric');
  }
  for (const [index, key] of ['cpu', 'gpu', 'vram'].entries()) {
    const number = buffer.readDoubleBE(41 + index * 8);
    metrics[key] = Number.isFinite(number) ? number : null;
  }

  const meta = JSON.parse(buffer.subarray(65));
  metrics.cpuTemp = finiteMetric(meta.cpuTemp, 0, 150);
  metrics.gpuTemp = finiteMetric(meta.gpuTemp, 0, 150);
  metrics.cpuPower = finiteMetric(meta.cpuPower, 0, 2000);
  metrics.gpuPower = finiteMetric(meta.gpuPower, 0, 2000);
  metrics.vramTotal = finiteMetric(meta.vramTotal, 1, Number.MAX_SAFE_INTEGER);
  metrics.hardware = String(meta.hardware || '').slice(0, 2048);

  meta.apps ??= [];
  if (!Array.isArray(meta.apps) || meta.apps.length > 24) throw Error('Invalid apps');
  metrics.apps = meta.apps.map(app => ({
    id: String(app.id).slice(0, 80),
    name: String(app.name).slice(0, 80),
    running: Boolean(app.running),
  }));

  const events = meta.events || [];
  if (!Array.isArray(events) || events.length > 500) throw Error('Invalid events');
  return {
    metrics,
    events: events.map(event => ({
      id: String(event.id).slice(0, 80),
      at: Number(event.at),
      kind: String(event.kind).slice(0, 80),
      detail: String(event.detail || '').slice(0, 1024),
    })),
    result: meta.result ? {
      id: String(meta.result.id).slice(0, 80),
      ok: Boolean(meta.result.ok),
      detail: String(meta.result.detail || '').slice(0, 1024),
    } : null,
  };
}

export function encodeCommand(command = {}) {
  const body = Buffer.from(JSON.stringify(command));
  const header = Buffer.alloc(9);
  Buffer.from([78, 77, 84, 1, 2]).copy(header);
  header.writeUInt32BE(body.length, 5);
  return Buffer.concat([header, body]);
}
