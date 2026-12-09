// Test cases for berite.java.jackson-default-typing (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.databind.ObjectMapper;

class JsonConfig {
    ObjectMapper legacy() {
        ObjectMapper m = new ObjectMapper();
        // ruleid: berite.java.jackson-default-typing
        m.enableDefaultTyping();
        return m;
    }

    ObjectMapper open() {
        ObjectMapper m = new ObjectMapper();
        // ruleid: berite.java.jackson-default-typing
        m.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);
        return m;
    }

    ObjectMapper scoped() {
        PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder().allowIfSubType("com.example.model.").build();
        ObjectMapper m = new ObjectMapper();
        // ok: berite.java.jackson-default-typing
        m.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);
        return m;
    }

    void fastjson() {
        // ruleid: berite.java.jackson-default-typing
        ParserConfig.getGlobalInstance().setAutoTypeSupport(true);
    }
}

class Envelope {
    // ruleid: berite.java.jackson-default-typing
    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, property = "@class")
    public Object payload;

    // ok: berite.java.jackson-default-typing
    @JsonTypeInfo(use = JsonTypeInfo.Id.NAME, property = "type")
    public Shape shape;

    // ok: berite.java.jackson-default-typing
    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
    public Shape typedShape;
}

// ok: berite.java.jackson-default-typing
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
abstract class UserMixin {
}

class SecurityModule {
    void setup(ObjectMapper m) {
        // ok: berite.java.jackson-default-typing
        SecurityJackson2Modules.enableDefaultTyping(m);
    }
}
