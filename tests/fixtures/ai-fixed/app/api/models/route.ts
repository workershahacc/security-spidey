// The list is fixed, so there is no model call here at all.
export async function GET() {
  return Response.json(['gpt-5-mini']);
}
