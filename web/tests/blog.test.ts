import { describe, expect, it } from "vitest";
import { groups, posts, postBySlug, readingMinutes } from "@/content/blog";
import { articles } from "@/content/docs";
import { deviceGuideBySlug } from "@/content/pseo-devices";
import { SITE } from "@/content/site";
import { servicePageBySlug } from "@/content/pseo-services";
import sitemap from "@/app/sitemap";

describe("Блог", () => {
  const entries = sitemap();
  const urls = entries.map((item) => item.url);
  it("публикует индекс и уникальные статьи", () => {
    expect(posts.length).toBeGreaterThan(0);
    expect(urls).toContain(SITE.origin + "/blog");
    expect(new Set(groups.map((group) => group.id)).size).toBe(groups.length);
    for (const field of ["slug", "title", "description"] as const)
      expect(new Set(posts.map((post) => post[field])).size).toBe(posts.length);
    expect(postBySlug("unknown-post")).toBeUndefined();
  });
  it.each(posts)("$slug связан с каталогом, источниками и картой сайта", (post) => {
    expect(post.slug).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
    expect(postBySlug(post.slug)).toBe(post);
    expect(post.topic.trim()).toBeTruthy();
    if (post.service !== undefined) expect(servicePageBySlug(post.service)).toBeDefined();
    else expect(deviceGuideBySlug(post.device)).toBeDefined();
    const url = SITE.origin + "/blog/" + post.slug;
    expect(entries.filter((entry) => entry.url === url)).toMatchObject([{ lastModified: post.updated }]);
    for (const iso of [post.published, post.updated]) {
      expect(new Date(iso).toISOString().slice(0, 10)).toBe(iso);
    }
    expect(Date.parse(post.updated)).toBeGreaterThanOrEqual(Date.parse(post.published));
    expect(readingMinutes(post)).toBeGreaterThan(0);
    expect(post.sources.length).toBeGreaterThan(0);
    for (const [label, href] of post.sources) {
      expect(label.trim()).toBeTruthy();
      expect(new URL(href).protocol).toBe("https:");
    }
    expect(post.sections.length).toBeGreaterThan(0);
    expect(new Set(post.sections.map(([heading]) => heading)).size).toBe(post.sections.length);
    for (const [heading, body, nextStep] of post.sections) {
      expect(heading.trim()).toBeTruthy();
      expect(body.trim()).toBeTruthy();
      if (nextStep) {
        const [label, href] = nextStep;
        const { pathname: path, hash } = new URL(href, SITE.origin);
        expect(label.trim()).toBeTruthy();
        expect(href).toMatch(/^\/[^/]/);
        expect(urls).toContain(SITE.origin + path);
        if (hash && path.startsWith("/docs/")) {
          const article = articles.find((a) => path === "/docs/" + a.slug);
          expect(article?.chapters.map((c) => c.id), href).toContain(hash.slice(1));
        }
      }
    }
    expect(post.related).not.toContain(post.slug);
    expect(new Set(post.related).size).toBe(post.related.length);
    for (const slug of post.related) expect(postBySlug(slug), slug).toBeDefined();
  });
});
