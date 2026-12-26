import { createHmac, timingSafeEqual } from 'node:crypto';

export default async function handler(request, response) {
  if (request.method !== 'POST') {
    return response.status(405).end();
  }

  const secret = process.env.LINE_CHANNEL_SECRET;
  if (!secret) {
    return response.status(500).end();
  }

  const chunks = [];
  for await (const chunk of request) {
    chunks.push(Buffer.from(chunk));
  }
  const body = Buffer.concat(chunks);

  const signature = Buffer.from(
    String(request.headers['x-line-signature'] ?? ''),
    'base64'
  );
  const expected = createHmac('sha256', secret).update(body).digest();

  if (signature.length !== expected.length || !timingSafeEqual(signature, expected)) {
    return response.status(401).end();
  }

  const { events = [] } = JSON.parse(body.toString('utf8'));

  for (const event of events) {
    if (
      event.source?.type === 'group' &&
      event.source.groupId &&
      event.message?.text === 'เช็กไอดีกลุ่ม'
    ) {
      console.log(`LINE_GROUP_ID: ${event.source.groupId}`);
    }
  }

  return response.status(200).end('OK');
}
