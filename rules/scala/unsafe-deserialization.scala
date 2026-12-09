// Test cases for berite.scala.unsafe-deserialization (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import java.io._

class Sessions {
  def read(in: InputStream): AnyRef = {
    // ruleid: berite.scala.unsafe-deserialization
    val ois = new ObjectInputStream(in)
    ois.readObject()
  }

  def readFiltered(in: InputStream): AnyRef = {
    // ok: berite.scala.unsafe-deserialization
    val ois = new ObjectInputStream(in)
    ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.*;!*"))
    ois.readObject()
  }

  def copy(o: Serializable): AnyRef = {
    val bos = new ByteArrayOutputStream()
    new ObjectOutputStream(bos).writeObject(o)
    // ok: berite.scala.unsafe-deserialization
    new ObjectInputStream(new ByteArrayInputStream(bos.toByteArray)).readObject()
  }

  // ruleid: berite.scala.unsafe-deserialization
  def xml(in: InputStream): AnyRef = new XMLDecoder(in).readObject()

  def kryo(k: Kryo): Unit = {
    // ruleid: berite.scala.unsafe-deserialization
    k.setRegistrationRequired(false)
  }
}
