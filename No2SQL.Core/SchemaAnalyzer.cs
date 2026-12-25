using MongoDB.Bson;
using MongoDB.Driver;
using No2SQL.Core.Models;
using System.Text.RegularExpressions;
using No2SQL.Utils;
namespace No2SQL.Core;


public partial class SchemaAnalyzer
{
    private readonly MongoConnection _connection;

    public SchemaAnalyzer(string? connectionString)
        : this(new MongoConnection(connectionString))
    {
    }

    /// <summary>
    /// Creates an analyzer over a shared connection. The MongoDB client is built on first use, so
    /// a missing or invalid connection string surfaces as <see cref="MongoConnectionSetupException"/>
    /// from the first method that reads MongoDB, not from this constructor.
    /// </summary>
    public SchemaAnalyzer(MongoConnection connection)
    {
        _connection = connection ?? throw new ArgumentNullException(nameof(connection));
    }
    /// <summary>
    /// Analyzes the specified database and returns a schema summary.
    /// </summary>
    /// <param name="databaseName">The name of the MongoDB database to inspect</param>
    /// <param name="cancellationToken">Stops the MongoDB calls when the caller gives up</param>
    /// <returns>A dictionary mapping collection names to field metadata</returns>
    public async Task<Dictionary<string, List<string>>> AnalyzeAsync(string databaseName, CancellationToken cancellationToken = default)
    {
        // Outside the try: a setup problem must not be wrapped or logged with a stack trace.
        var client = _connection.Client;
        try
        {
            var result = new Dictionary<string, List<string>>();
            var db = client.GetDatabase(databaseName);
            // Get all collections in the database
            var collections = await db.ListCollectionNamesAsync(cancellationToken: cancellationToken);
            var collectionNames = await collections.ToListAsync(cancellationToken);

            foreach (var collectionName in collectionNames)
            {
                var collection = db.GetCollection<BsonDocument>(collectionName);

                var sample = await collection.Find(Builders<BsonDocument>.Filter.Empty).Limit(1).FirstOrDefaultAsync(cancellationToken);

                var fields = new List<string>();

                if (sample != null)
                {
                    foreach (var kvp in sample.ToBsonDocument().Elements)
                    {
                        fields.Add($"{kvp.Name} ({kvp.Value.BsonType})");
                    }
                }

                result[collectionName] = fields;
            }

            return result;

        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The caller gave up: not an error, so nothing to log or wrap.
            throw;
        }
        catch (Exception ex)
        {
            if (ex.InnerException != null)
            {
                Console.Error.WriteLine($"Inner Exception: {ex.InnerException.Message}");
            }
            Console.Error.WriteLine($"Error in AnalyzeAsync: {ex.Message}\n{ex.StackTrace}");
            throw new Exception($"Error analyzing database '{databaseName}': {ex.Message}", ex);

        }

    }

    /// <summary>
    /// Lists all available databases on the MongoDB server.
    /// </summary>
    /// <param name="cancellationToken">Stops the MongoDB calls when the caller gives up</param>
    /// <returns>A list of database names</returns>
    public async Task<List<string>> ListDatabasesAsync(CancellationToken cancellationToken = default)
    {
        // Outside the try: a setup problem must not be wrapped or logged with a stack trace.
        var client = _connection.Client;
        try
        {
            var databases = await client.ListDatabaseNamesAsync(cancellationToken);
            return await databases.ToListAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The caller gave up: not an error, so nothing to log or wrap.
            throw;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error listing databases: {ex.Message}\n{ex.StackTrace}");
            throw new Exception($"Error listing databases: {ex.Message}", ex);
        }
    }


    public async Task<Dictionary<string, SampledCollection>> SampleCollectionsAsync(string databaseName, CancellationToken cancellationToken = default)
    {
        var db = _connection.Client.GetDatabase(databaseName);

        var collections = await db.ListCollectionNamesAsync(cancellationToken: cancellationToken);
        var collectionNames = await collections.ToListAsync(cancellationToken);

        var result = new Dictionary<string, SampledCollection>();

        foreach (var name in collectionNames)
        {
            var col = db.GetCollection<BsonDocument>(name);

            // Sample once
            var docs = await col.Find(FilterDefinition<BsonDocument>.Empty)
                                .Limit(300)
                                .ToListAsync(cancellationToken);

            result[name] = Sample(name, docs);
        }

        return result;
    }

    /// <summary>
    /// Works out what the analysis needs to know about one collection from its sampled documents:
    /// the primary key, the ID-like fields with their values, and the alternate keys. Reads no database.
    /// </summary>
    public static SampledCollection Sample(string name, List<BsonDocument> docs)
    {
        var fkPattern = MyRegex();

        var sampled = new SampledCollection
        {
            Name = name,
            Documents = docs
        };

        if (docs.Count == 0)
        {
            return sampled;
        }

        // Detect PK field from first doc
        sampled.PrimaryKeyField = Util.DetectPrimaryKeyField(docs[0]);

        // Extract PK values
        if (sampled.PrimaryKeyField != null)
        {
            sampled.PrimaryKeyValues = ValuesOf(docs, sampled.PrimaryKeyField);
            sampled.NumericPrimaryKeyValues = docs
                .Where(d => d.Contains(sampled.PrimaryKeyField) && IsNumber(d.GetValue(sampled.PrimaryKeyField)))
                .Select(d => Util.NormalizeId(d.GetValue(sampled.PrimaryKeyField)))
                .Where(v => v is not null)
                .Select(v => v!)
                .ToHashSet();
        }

        // Discover ID-like fields
        foreach (var doc in docs)
        {
            foreach (var element in doc.Elements)
            {
                if (fkPattern.IsMatch(element.Name))
                {
                    sampled.IdLikeFields.Add(element.Name);
                }
            }
        }

        // Extract ID-like field values
        foreach (var field in sampled.IdLikeFields)
        {
            sampled.IdLikeFieldValues[field] = ValuesOf(docs, field);
        }

        // Alternate keys: a field named after the collection (teacherId in Teachers), or plain "id",
        // that holds a different value in every sampled document. Other collections may point at it
        // instead of at _id.
        var candidates = sampled.IdLikeFields
            .Where(field => IsNamedAfterCollection(field, name))
            .Concat(docs.SelectMany(d => d.Names).Where(IsPlainId).Distinct());

        foreach (var field in candidates)
        {
            if (field != sampled.PrimaryKeyField && HoldsADifferentValueInEveryDocument(docs, field))
            {
                sampled.AlternateKeys[field] = ValuesOf(docs, field);
            }
        }

        return sampled;
    }

    private static bool IsNumber(BsonValue value) =>
        value.BsonType is BsonType.Int32 or BsonType.Int64 or BsonType.Double or BsonType.Decimal128;

    private static HashSet<string> ValuesOf(List<BsonDocument> docs, string field) =>
        docs
            .Where(d => d.Contains(field))
            .Select(d => Util.NormalizeId(d.GetValue(field)))
            .Where(v => v is not null)
            .Select(v => v!)
            .ToHashSet();

    /// <summary>
    /// True when every document has the field with a single value (no null, array or sub-document)
    /// and no two documents share a value.
    /// </summary>
    public static bool HoldsADifferentValueInEveryDocument(IReadOnlyCollection<BsonDocument> docs, string field)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var doc in docs)
        {
            if (!doc.TryGetValue(field, out var value) || value.IsBsonNull || value.IsBsonDocument || value.IsBsonArray)
            {
                return false;
            }

            var normalized = Util.NormalizeId(value);
            if (normalized is null || !seen.Add(normalized))
            {
                return false;
            }
        }

        return docs.Count > 0;
    }

    private static bool IsPlainId(string field) => string.Equals(field, "id", StringComparison.OrdinalIgnoreCase);

    // Letters and digits only, lower case: "chair_Teacher-Id" → "chairteacherid".
    private static string Fold(string name) =>
        new(name.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    // The names one document of a collection may go by: "Teachers" → teachers, teacher; "Categories" → category.
    private static IEnumerable<string> EntityNames(string collection)
    {
        var folded = Fold(collection);
        if (folded.Length == 0)
        {
            yield break;
        }

        yield return folded;

        if (folded.Length > 3 && folded.EndsWith("ies", StringComparison.Ordinal))
        {
            yield return folded[..^3] + "y";
        }

        if (folded.Length > 2 && folded.EndsWith("es", StringComparison.Ordinal))
        {
            yield return folded[..^2];
        }

        if (folded.Length > 1 && folded.EndsWith('s'))
        {
            yield return folded[..^1];
        }
    }

    /// <summary>True for teacherId, teacher_id or TeachersID in a collection called Teachers.</summary>
    public static bool IsNamedAfterCollection(string field, string collection)
    {
        var match = MyRegex().Match(field);
        if (!match.Success)
        {
            return false;
        }

        var stem = Fold(match.Groups[1].Value);
        return stem.Length > 0 && EntityNames(collection).Contains(stem);
    }

    /// <summary>
    /// True when the name of a field says it points at the given key of the given collection: the name
    /// ends, at the start of a word, with the key's name (chairTeacherId, advisor_teacher_id and teacherId
    /// for the key teacherId), or with the collection's name and "id" when the key is plain "id" (userId
    /// for users.id). borderId does not point at orderId: "order" does not start a word there.
    /// </summary>
    public static bool NameRefersToKey(string field, string keyField, string keyCollection)
    {
        var wanted = IsPlainId(keyField)
            ? EntityNames(keyCollection).Select(entity => entity + "id").ToHashSet(StringComparer.Ordinal)
            : new HashSet<string>(StringComparer.Ordinal) { Fold(keyField) };

        for (var i = 0; i < field.Length; i++)
        {
            if ((i == 0 || StartsAWord(field, i)) && wanted.Contains(Fold(field[i..])))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// True when the name of a field says it points at a document of the given collection: the name ends,
    /// at the start of a word, with the collection's name and "id" (statusId, status_id and
    /// previousStatusId for Statuses).
    /// </summary>
    public static bool NameRefersToCollection(string field, string collection) =>
        NameRefersToKey(field, "id", collection);

    // The same for the primary key of a sampled collection. It is _id in a real database; where a
    // collection has none, the key field's own name counts as well (employeeId for the key employeeId).
    private static bool NameRefersToPrimaryKey(string field, SampledCollection target) =>
        NameRefersToCollection(field, target.Name)
        || (target.PrimaryKeyField is { } key && key != "_id" && NameRefersToKey(field, key, target.Name));

    private static bool StartsAWord(string name, int index) =>
        !char.IsLetterOrDigit(name[index - 1])
        || (char.IsUpper(name[index]) && !char.IsUpper(name[index - 1]));

    /// <summary>
    /// Gets field relationships for a specific collection in the specified database.
    /// </summary>
    /// <param name="databaseName"></param>
    /// <param name="cancellationToken">Stops the MongoDB calls when the caller gives up</param>
    /// <returns></returns>
    public async Task<Dictionary<string, List<string>>> GetFieldRelationshipsAsync(string databaseName, CancellationToken cancellationToken = default)
    {
        var samples = await SampleCollectionsAsync(databaseName, cancellationToken);

        return samples.ToDictionary(
            kvp => kvp.Key,
            kvp => kvp.Value.IdLikeFields.ToList()
        );

    }

    /// <summary>
    /// Gets all relationships by comparing ID-like fields to the _id values, and to the alternate keys, of the
    /// other collections in the specified database.
    /// </summary>
    /// <param name="databaseName"></param>
    /// <param name="cancellationToken">Stops the MongoDB calls when the caller gives up</param>
    /// <returns></returns>
    public async Task<List<Relationship>> GetRelationshipsAsync(string databaseName, CancellationToken cancellationToken = default)
    {
        var samples = await SampleCollectionsAsync(databaseName, cancellationToken);
        return InferRelationships(samples.Values);
    }

    /// <summary>
    /// Infers the relationships between sampled collections. Reads no database.
    /// <list type="bullet">
    /// <item>An ID-like field points at another collection when its values are found among that collection's
    /// primary key values (<see cref="Relationship.ToField"/> stays null). A primary key value that is a
    /// number counts only when the field's name says so as well, see <see cref="NameRefersToCollection"/>:
    /// statusId with the values 1 to 3 points at Statuses, not at every collection numbered from 1.</item>
    /// <item>It points at an alternate key of another collection (<see cref="Relationship.ToField"/> is the
    /// key) when its values are found among the key's values and its name says so, see
    /// <see cref="NameRefersToKey"/>. Values alone are not enough here: small numbers match by accident.</item>
    /// </list>
    /// Per pair of field and collection the better match wins, the primary key on a tie.
    /// </summary>
    public static List<Relationship> InferRelationships(IReadOnlyCollection<SampledCollection> samples)
    {
        var relationships = new List<Relationship>();

        foreach (var source in samples)
        {
            foreach (var fkField in source.IdLikeFields)
            {
                if (fkField == "_id")
                    continue;

                if (!source.IdLikeFieldValues.TryGetValue(fkField, out var fkValues))
                    continue;

                if (fkValues.Count == 0)
                    continue;

                foreach (var target in samples)
                {
                    if (source.Name == target.Name)
                        continue;

                    if (target.Name.StartsWith("embedded_"))
                        continue;

                    string? toField = null;
                    var confidence = Confidence(fkValues, target.PrimaryKeyValues,
                        NameRefersToPrimaryKey(fkField, target) ? null : target.NumericPrimaryKeyValues);

                    foreach (var key in target.AlternateKeys)
                    {
                        if (!NameRefersToKey(fkField, key.Key, target.Name))
                            continue;

                        var keyConfidence = Confidence(fkValues, key.Value);
                        if (keyConfidence > confidence)
                        {
                            confidence = keyConfidence;
                            toField = key.Key;
                        }
                    }

                    if (confidence < 0.01)
                        continue;

                    relationships.Add(new Relationship
                    {
                        FromCollection = source.Name,
                        ToCollection = target.Name,
                        FieldName = fkField,
                        Confidence = confidence,
                        ToField = toField
                    });
                }
            }
        }

        return relationships;
    }

    // The share of the field's values found among the key's values, not counting the key values in `except`.
    private static double Confidence(HashSet<string> fkValues, HashSet<string> keyValues, HashSet<string>? except = null)
    {
        var matches = fkValues.Count(value => keyValues.Contains(value) && except?.Contains(value) != true);
        return (double)matches / fkValues.Count;
    }

    public async Task<List<CollectionSchema>> AnalyzeCollectionsAsync(string databaseName, CancellationToken cancellationToken = default)
    {
        var samples = await SampleCollectionsAsync(databaseName, cancellationToken);
        return BuildSchemas(samples.Values);
    }

    /// <summary>Builds the schema of every sampled collection. Reads no database.</summary>
    public static List<CollectionSchema> BuildSchemas(IReadOnlyCollection<SampledCollection> samples)
    {
        var result = new List<CollectionSchema>();

        foreach (var sample in samples)
        {
            var name = sample.Name;
            var docs = sample.Documents;

            if (docs.Count == 0)
            {
                result.Add(new CollectionSchema
                {
                    Name = name,
                    PrimaryKey = "_id",
                    IsEmbedded = name.StartsWith("embedded_")
                });
                continue;
            }

            var schema = new CollectionSchema
            {
                Name = name,
                PrimaryKey = sample.PrimaryKeyField ?? "_id"
            };

            foreach (var doc in docs)
            {
                foreach (var el in doc.Elements)
                {
                    var field = el.Name;

                    if (!schema.Fields.ContainsKey(field))
                        schema.Fields[field] = el.Value.BsonType;

                    if (!schema.Nullability.ContainsKey(field))
                        schema.Nullability[field] = false;

                    if (el.Value.IsBsonNull)
                        schema.Nullability[field] = true;

                    if (!schema.SampleValues.ContainsKey(field))
                        schema.SampleValues[field] = new List<string>();

                    var normalized = Util.NormalizeId(el.Value);
                    if (normalized != null && schema.SampleValues[field].Count < 20)
                        schema.SampleValues[field].Add(normalized);

                    if (el.Value.IsString)
                        schema.MaxStringLength[field] = Math.Max(schema.MaxStringLength.GetValueOrDefault(field), el.Value.AsString.Length);
                }
            }

            foreach (var field in schema.Fields.Keys)
            {
                if (HoldsADifferentValueInEveryDocument(docs, field))
                    schema.UniqueFields.Add(field);
            }

            schema.Nullability[schema.PrimaryKey] = false;
            schema.IsEmbedded = name.StartsWith("embedded_");

            result.Add(schema);
        }

        return result;
    }


    [GeneratedRegex(@"(.+?)(_id|Id)$", RegexOptions.IgnoreCase, "en-US")]
    private static partial Regex MyRegex();

}

public class SampledCollection
{
    public string Name { get; set; } = "";
    public List<BsonDocument> Documents { get; set; } = new();
    public HashSet<string> IdLikeFields { get; set; } = new();
    public Dictionary<string, HashSet<string>> IdLikeFieldValues { get; set; } = new();
    public string? PrimaryKeyField { get; set; }
    public HashSet<string> PrimaryKeyValues { get; set; } = new();

    /// <summary>
    /// The primary key values that are numbers in the sampled documents. Numbers match by accident
    /// (every collection numbered from 1 holds 1, 2 and 3), so a field is linked to them only when its
    /// name points at this collection too.
    /// </summary>
    public HashSet<string> NumericPrimaryKeyValues { get; set; } = new();

    /// <summary>
    /// Fields besides the primary key that identify a document, with their values: a field named after the
    /// collection (teacherId in Teachers) or plain "id" that differs in every sampled document.
    /// </summary>
    public Dictionary<string, HashSet<string>> AlternateKeys { get; set; } = new();
}
