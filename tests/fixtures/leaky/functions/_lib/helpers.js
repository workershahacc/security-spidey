export const slug = (value) => String(value).toLowerCase().replaceAll(' ', '-');

export async function requireAdmin(request) {
  return request.headers.get('authorization') === 'Bearer x';
}
