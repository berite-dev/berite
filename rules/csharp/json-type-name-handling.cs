// Test cases for berite.csharp.json-type-name-handling (opengrep --test). AGPL-3.0, see LICENSE.
using Newtonsoft.Json;

public class Messages
{
    // ruleid: berite.csharp.json-type-name-handling
    [JsonProperty(TypeNameHandling = TypeNameHandling.Auto)]
    public object Payload { get; set; }

    public object Read(string json)
    {
        // ruleid: berite.csharp.json-type-name-handling
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        return JsonConvert.DeserializeObject(json, settings);
    }

    public object Read2(string json)
    {
        var settings = new JsonSerializerSettings();
        // ruleid: berite.csharp.json-type-name-handling
        settings.TypeNameHandling = TypeNameHandling.Objects;
        return JsonConvert.DeserializeObject(json, settings);
    }

    public object Safe(string json)
    {
        // ok: berite.csharp.json-type-name-handling
        var s1 = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        // ok: berite.csharp.json-type-name-handling
        var s2 = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto, SerializationBinder = new KnownTypesBinder() };
        var s3 = new JsonSerializerSettings();
        // ok: berite.csharp.json-type-name-handling
        s3.TypeNameHandling = TypeNameHandling.Auto;
        s3.SerializationBinder = new KnownTypesBinder();
        return JsonConvert.DeserializeObject(json, s1);
    }
}
