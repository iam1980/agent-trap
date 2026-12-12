export async function POST(request: Request) {
  return Response.json({ received: await request.text() });
}

export function GET() {
  return Response.json({ orders: [] });
}
