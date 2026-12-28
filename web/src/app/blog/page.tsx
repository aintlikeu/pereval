import type { Metadata } from "next";
import { groups, posts } from "@/content/blog";
import { SITE } from "@/content/site";
import { pageOpenGraph } from "@/lib/metadata";
import { PostCard } from "@/components/PostCard";
import { JsonLd } from "@/components/JsonLd";
import { DedicatedLink } from "@/components/dedicated/DedicatedLink";

const title = "Блог о DNS, нейросетях, приложениях и играх";
const description =
  "Что делать, если не работает ChatGPT, телефон не видит частный DNS или консоль не входит в сеть. Пошаговые проверки и инструкции команды Перевала.";
export const metadata: Metadata = {
  title,
  description,
  alternates: { canonical: "/blog" },
  openGraph: pageOpenGraph({ url: "/blog", title, description }),
};

export default function Blog() {
  return (
    <div className="wrap py-14">
      <p className="eyebrow">Блог Перевала</p>
      <h1 className="mt-4 max-w-[26ch] text-4xl font-semibold leading-tight tracking-tight sm:text-5xl">
        DNS, нейросети, приложения и игры
      </h1>
      <p className="mt-4 max-w-[62ch] text-lg text-mute">
        Как найти причину сбоя и понять, когда поможет настройка DNS, а когда стоит проверить аккаунт или дождаться восстановления сервиса.
      </p>
      <nav aria-label="Разделы блога" className="mt-7 flex flex-wrap gap-2">
        {groups.map(({ id, title }) => (
          <a key={id} href={"#" + id} className="rounded-full border border-line bg-panel px-3 py-2 text-sm text-ink no-underline hover:border-accent">
            {title}
          </a>
        ))}
      </nav>
      {groups.map(({ id, title, posts }) => (
        <section key={id} id={id} className="mt-12 scroll-mt-24">
          <h2 className="mb-5 text-2xl font-semibold tracking-tight">{title}</h2>
          <div className="grid gap-5 md:grid-cols-2">
            {posts.map((post, index) => (
              <PostCard post={post} key={post.slug} featured={index === 0 && posts.length % 2 === 1} />
            ))}
          </div>
        </section>
      ))}
      <DedicatedLink source="blog/index" href="/dedicated#compare" className="btn-secondary mt-8">
        Сравнить тарифы на странице Dedicated
      </DedicatedLink>
      <JsonLd
        data={{
          "@context": "https://schema.org",
          "@type": "Blog",
          name: title,
          description,
          inLanguage: "ru",
          url: SITE.origin + "/blog",
          blogPost: posts.map((post) => ({ "@type": "BlogPosting", headline: post.title, url: SITE.origin + "/blog/" + post.slug })),
        }}
      />
    </div>
  );
}
