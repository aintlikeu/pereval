import claude from "./claude";
import codex from "./codex";
import cursor from "./cursor";
import gemini from "./gemini";
import copilot from "./copilot";
import ai from "./ai";
import dev from "./development";
import apps from "./apps";
import games from "./games";
import dns from "./dns";

type Link = [label: string, href: string];

export type Post = {
  slug: string;
  topic: string;
  related: [string, string];
  title: string;
  description: string;
  published: string;
  updated: string;
  sources: [Link, ...Link[]];
  sections: [heading: string, body: string, nextStep?: Link][];
} & ({ service: string; device?: never } | { device: string; service?: never });

export { claude };
export const dedicatedPosts: Post[] = [claude, codex, cursor, gemini, copilot];

export const groups = [
  { id: "ai", title: "Нейросети и ИИ-помощники", posts: ai },
  { id: "dns", title: "DNS на телефоне и компьютере", posts: dns },
  { id: "dev", title: "Разработка и API", posts: dev },
  { id: "apps", title: "Работа и музыка", posts: apps },
  { id: "games", title: "Игры и консоли", posts: games },
  { id: "ip", title: "Постоянный IP для ИИ-агентов", posts: dedicatedPosts },
];

export const posts = groups.flatMap((group) => group.posts);
export const postBySlug = (slug: string) => posts.find((post) => post.slug === slug);

export function readingMinutes(post: Post) {
  const words = post.sections.map(([heading, body]) => heading + " " + body).join(" ");
  return Math.ceil(words.trim().split(/\s+/).length / 180);
}
