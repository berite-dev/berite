<!-- Test cases for berite.vue.v-html-dynamic (opengrep --test). AGPL-3.0, see LICENSE. -->
<template>
  <article>
    <!-- ruleid: berite.vue.v-html-dynamic -->
    <div class="body" v-html="post.body"></div>
    <!-- ruleid: berite.vue.v-html-dynamic -->
    <div v-html="renderMarkdown(comment.text)"></div>
    <!-- ruleid: berite.vue.v-html-dynamic -->
    <span :innerHTML="item.label"></span>
    <!-- ruleid: berite.vue.v-html-dynamic -->
    <span v-html="`<em>${user.name}</em>`"></span>

    <!-- ok: berite.vue.v-html-dynamic -->
    <div v-html="'<hr>'"></div>
    <!-- ok: berite.vue.v-html-dynamic -->
    <div v-html="$t('terms.html')"></div>
    <!-- ok: berite.vue.v-html-dynamic -->
    <div v-html="DOMPurify.sanitize(post.body)"></div>
    <!-- ok: berite.vue.v-html-dynamic -->
    <div v-html="sanitizedBody"></div>
    <!-- ok: berite.vue.v-html-dynamic -->
    <div>{{ post.body }}</div>
    <!-- ok: berite.vue.v-html-dynamic -->
    <div v-html="$route.query.q"></div>
    <!-- ok: berite.vue.v-html-dynamic -->
    <div v-html="query"></div>
    <!-- ok: berite.vue.v-html-dynamic -->
    <div v-html="rendered"></div>
    <!-- ok: berite.vue.v-html-dynamic -->
    <div v-html="render(post.body)"></div>
  </article>
</template>

<script setup>
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import DOMPurify from 'dompurify'
import MarkdownIt from 'markdown-it'

const md = new MarkdownIt()
const props = defineProps(['post'])
const route = useRoute()
const query = route.query.q
const rendered = computed(() => {
  const html = md.render(props.post.body)
  return DOMPurify.sanitize(html)
})
const render = (text) =>
  DOMPurify.sanitize(md.render(text))
</script>
