<!-- Test cases for berite.vue.target-blank-noopener (opengrep --test). AGPL-3.0, see LICENSE. -->
<template>
  <footer>
    <!-- ruleid: berite.vue.target-blank-noopener -->
    <a href="https://partner.example/docs" target="_blank">Docs</a>
    <!-- ruleid: berite.vue.target-blank-noopener -->
    <a target="_blank" class="ext" :href="'https://partner.example/help'">Help</a>
    <!-- ruleid: berite.vue.target-blank-noopener -->
    <a
      href="//cdn.example/file.pdf"
      target="_blank">PDF</a>

    <!-- ok: berite.vue.target-blank-noopener -->
    <a href="https://partner.example/docs" target="_blank" rel="noopener noreferrer">Docs</a>
    <!-- ok: berite.vue.target-blank-noopener -->
    <a href="/help" target="_blank">Help</a>
    <!-- ok: berite.vue.target-blank-noopener -->
    <a :href="item.url" target="_blank">Link</a>
    <!-- ok: berite.vue.target-blank-noopener -->
    <router-link to="/about" target="_blank">About</router-link>
  </footer>
</template>
