'use client';

// Planted: the model's answer is inserted as HTML.
export function Chat({ messages }) {
  return messages.map((message, i) => <div key={i} dangerouslySetInnerHTML={{ __html: message.content }} />);
}
