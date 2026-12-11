// Test cases for berite.kotlin.unsafe-deserialization (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import java.io.*

class Sessions {
    fun read(input: InputStream): Any {
        // ruleid: berite.kotlin.unsafe-deserialization
        val ois = ObjectInputStream(input)
        return ois.readObject()
    }

    fun readFiltered(input: InputStream): Any {
        // ok: berite.kotlin.unsafe-deserialization
        val ois = ObjectInputStream(input)
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.*;!*"))
        return ois.readObject()
    }

    fun copy(o: Serializable): Any {
        val bos = ByteArrayOutputStream()
        ObjectOutputStream(bos).writeObject(o)
        // ok: berite.kotlin.unsafe-deserialization
        return ObjectInputStream(ByteArrayInputStream(bos.toByteArray())).readObject()
    }

    // ruleid: berite.kotlin.unsafe-deserialization
    fun xml(input: InputStream): Any = XMLDecoder(input).readObject()

    fun kryo(kryo: Kryo) {
        // ruleid: berite.kotlin.unsafe-deserialization
        kryo.isRegistrationRequired = false
    }
}
