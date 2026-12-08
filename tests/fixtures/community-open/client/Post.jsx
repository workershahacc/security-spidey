// Planted: user text inserted as HTML.
export function Post({ post }) {
  return <div className="post" dangerouslySetInnerHTML={{ __html: post.body }} />;
}
