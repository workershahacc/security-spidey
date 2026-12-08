import DOMPurify from 'dompurify';

export function Post({ post }) {
  return <div className="post" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(post.body) }} />;
}
