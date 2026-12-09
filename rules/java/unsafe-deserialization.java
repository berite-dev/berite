// Test cases for berite.java.unsafe-deserialization (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import java.beans.XMLDecoder;
import java.io.*;

class Sessions {
    Object read(InputStream in) throws Exception {
        // ruleid: berite.java.unsafe-deserialization
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }

    Object readFiltered(InputStream in) throws Exception {
        // ok: berite.java.unsafe-deserialization
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.*;!*"));
        return ois.readObject();
    }

    Object readChecked(InputStream in) throws Exception {
        // ok: berite.java.unsafe-deserialization
        ObjectInputStream ois = new ObjectInputStream(in) {
            @Override
            protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
                if (!desc.getName().startsWith("com.example.")) throw new InvalidClassException(desc.getName());
                return super.resolveClass(desc);
            }
        };
        return ois.readObject();
    }

    Object copy(Serializable o) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        new ObjectOutputStream(bos).writeObject(o);
        // ok: berite.java.unsafe-deserialization
        return new ObjectInputStream(new ByteArrayInputStream(bos.toByteArray())).readObject();
    }

    Object xml(InputStream in) {
        // ruleid: berite.java.unsafe-deserialization
        return new XMLDecoder(in).readObject();
    }

    Object xstream(String xml) {
        XStream xstream = new XStream();
        // ruleid: berite.java.unsafe-deserialization
        return xstream.fromXML(xml);
    }

    Object xstreamSafe(String xml) {
        XStream xstream = new XStream();
        xstream.allowTypes(new Class[] {Contact.class});
        // ok: berite.java.unsafe-deserialization
        return xstream.fromXML(xml);
    }

    Object bytes(byte[] b) {
        // ruleid: berite.java.unsafe-deserialization
        return SerializationUtils.deserialize(b);
    }

    void kryo(Kryo kryo) {
        // ruleid: berite.java.unsafe-deserialization
        kryo.setRegistrationRequired(false);
    }
}

class SafeStream extends ObjectInputStream {
    SafeStream(InputStream in) throws IOException {
        super(in);
    }
}
