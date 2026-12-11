<!-- Test cases for berite.vue.javascript-url (opengrep --test). AGPL-3.0, see LICENSE. -->
<template>
  <ul>
    <!-- ruleid: berite.vue.javascript-url -->
    <li><a :href="'javascript:openItem(' + item.name + ')'">Open</a></li>
    <!-- ruleid: berite.vue.javascript-url -->
    <li><a :href="`javascript:show('${note}')`">Note</a></li>
    <!-- ok: berite.vue.javascript-url -->
    <li><a href="javascript:void(0)" @click="openItem(item.name)">Open</a></li>
    <!-- ok: berite.vue.javascript-url -->
    <li><a :href="'javascript:void(0)'">Open</a></li>
    <!-- ok: berite.vue.javascript-url -->
    <li><a :href="'/items/' + item.id">Open</a></li>
  </ul>
</template>

<script setup>
function go(code) {
  // ruleid: berite.vue.javascript-url
  link.href = 'javascript:run(' + code + ')'
  // ruleid: berite.vue.javascript-url
  window.location = `javascript:alert('${code}')`
  // ok: berite.vue.javascript-url
  link.href = 'javascript:void(0)'
}
</script>
