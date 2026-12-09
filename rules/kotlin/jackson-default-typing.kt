// Test cases for berite.kotlin.jackson-default-typing (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import com.fasterxml.jackson.databind.ObjectMapper

class JsonConfig {
    fun legacy(): ObjectMapper {
        val m = ObjectMapper()
        // ruleid: berite.kotlin.jackson-default-typing
        m.enableDefaultTyping()
        return m
    }

    // ruleid: berite.kotlin.jackson-default-typing
    fun open() = ObjectMapper().activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL)

    fun scoped(): ObjectMapper {
        val ptv = BasicPolymorphicTypeValidator.builder().allowIfSubType("com.example.model.").build()
        // ok: berite.kotlin.jackson-default-typing
        return ObjectMapper().activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL)
    }

    fun security(m: ObjectMapper) {
        // ok: berite.kotlin.jackson-default-typing
        SecurityJackson2Modules.enableDefaultTyping(m)
    }
}
