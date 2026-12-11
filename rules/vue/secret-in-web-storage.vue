<!-- Test cases for berite.vue.secret-in-web-storage (opengrep --test). AGPL-3.0, see LICENSE. -->
<script>
export default {
  methods: {
    remember(form) {
      // ruleid: berite.vue.secret-in-web-storage
      localStorage.setItem('password', form.password)
      // ruleid: berite.vue.secret-in-web-storage
      sessionStorage.setItem('client-secret', form.clientSecret)
      // ruleid: berite.vue.secret-in-web-storage
      localStorage['cardNumber'] = form.card
      // ruleid: berite.vue.secret-in-web-storage
      localStorage.userPassword = form.password
      // ok: berite.vue.secret-in-web-storage
      localStorage.setItem('rememberPassword', 'true')
      // ok: berite.vue.secret-in-web-storage
      localStorage.setItem('passwordChangedAt', Date.now())
      // ok: berite.vue.secret-in-web-storage
      localStorage.setItem('password', false)
      // ok: berite.vue.secret-in-web-storage
      localStorage.setItem('username', form.username)
    },
  },
}
</script>
