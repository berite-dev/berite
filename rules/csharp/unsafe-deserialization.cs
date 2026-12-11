// Test cases for berite.csharp.unsafe-deserialization (opengrep --test). AGPL-3.0, see LICENSE.
using System.Runtime.Serialization.Formatters.Binary;
using System.Text.Json;
using System.Web.Script.Serialization;
using System.Xml.Serialization;

public class SessionStore
{
    public object Load(Stream s)
    {
        var f = new BinaryFormatter();
        // ruleid: berite.csharp.unsafe-deserialization
        return f.Deserialize(s);
    }

    public object Load1(byte[] buf)
    {
        // ruleid: berite.csharp.unsafe-deserialization
        return (new BinaryFormatter()).Deserialize(new MemoryStream(buf));
    }

    public object Load2(string data, string typeName)
    {
        // ruleid: berite.csharp.unsafe-deserialization
        var js = new JavaScriptSerializer(new SimpleTypeResolver());
        // ruleid: berite.csharp.unsafe-deserialization
        var x = new XmlSerializer(Type.GetType(typeName));
        LosFormatter los = new LosFormatter();
        // ruleid: berite.csharp.unsafe-deserialization
        var state = los.Deserialize(data);
        return js.DeserializeObject(data);
    }

    public byte[] Save(object value)
    {
        var ms = new MemoryStream();
        // ok: berite.csharp.unsafe-deserialization
        var bf = new BinaryFormatter();
        // ok: berite.csharp.unsafe-deserialization
        bf.Serialize(ms, value);
        return ms.ToArray();
    }

    public Cart Safe(string json)
    {
        // ok: berite.csharp.unsafe-deserialization
        var plain = new JavaScriptSerializer();
        // ok: berite.csharp.unsafe-deserialization
        var xs = new XmlSerializer(typeof(Cart));
        return JsonSerializer.Deserialize<Cart>(json);
    }
}
