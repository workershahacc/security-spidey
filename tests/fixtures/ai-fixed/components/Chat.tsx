'use client';

export function Chat({ messages }) {
  return messages.map((message, i) => <p key={i}>{message.content}</p>);
}
