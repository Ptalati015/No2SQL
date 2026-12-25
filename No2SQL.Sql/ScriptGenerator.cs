using MongoDB.Bson;
using MongoDB.Driver;
using No2SQL.Core;
using No2SQL.Core.Models;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using No2SQL.Utils;
using No2SQL.Sql.Models;
using System.Security.Cryptography;
using System.Text;
using System.Globalization;
using System.Runtime.CompilerServices;
using MongoDB.Bson.IO;
namespace No2SQL.Sql;

public class ScriptGenerator
{
    private readonly MongoConnection _connection;
    private static readonly IFormatProvider Invariant = CultureInfo.InvariantCulture;
    private static readonly JsonWriterSettings CompactJsonSettings = new()
    {
        Indent = false,
        OutputMode = JsonOutputMode.RelaxedExtendedJson
    };

    public ScriptGenerator(string? connectionString)
        : this(new MongoConnection(connectionString))
    {
    }

    /// <summary>
    /// Creates a generator over a shared connection. The MongoDB client is built on first use, so
    /// a missing or invalid connection string surfaces as <see cref="MongoConnectionSetupException"/>
    /// from the methods that read MongoDB, not from this constructor.
    /// </summary>
    public ScriptGenerator(MongoConnection connection)
    {
        _connection = connection ?? throw new ArgumentNullException(nameof(connection));
    }

    public SqlSchemaOutput GenerateSqlFromInference(List<CollectionSchema> collections, List<Relationship> relationships) =>
        BuildSqlSchema(collections, relationships);

    /// <summary>
    /// Builds the MySQL script for the analysed collections and their relationships. Reads no database.
    /// Every statement of the script is meant to run on MySQL 8 as it is:
    /// <list type="bullet">
    /// <item>A key column (primary key, foreign key column, referenced column) never gets a type MySQL cannot
    /// index: text becomes VARCHAR, as long as the longest sampled value and at least 255.</item>
    /// <item>A text key column, and every column a foreign key joins it to, gets COLLATE utf8mb4_bin, so
    /// keys that differ only by case or accent stay different, as they are in MongoDB.</item>
    /// <item>A foreign key column takes the type of the column it points at when the two would not be
    /// compatible, for example INT and BIGINT.</item>
    /// <item>A relationship with <see cref="Relationship.ToField"/> points at that column, which gets a
    /// UNIQUE KEY, instead of at the primary key.</item>
    /// <item>A relationship the script cannot express is left out and named in <see cref="SqlSchemaOutput.Notes"/>,
    /// which are also written as comments at the top of the script.</item>
    /// </list>
    /// </summary>
    public static SqlSchemaOutput BuildSqlSchema(IReadOnlyList<CollectionSchema> collections, IReadOnlyList<Relationship> relationships)
    {
        var output = new SqlSchemaOutput();
        var notes = output.Notes;
        var byName = collections.ToDictionary(c => c.Name, c => c);

        // 1. One table per collection that is not embedded, with the natural type of every column.
        var plans = new Dictionary<string, TablePlan>(StringComparer.Ordinal);
        foreach (var col in collections)
        {
            if (col.IsEmbedded)
                continue;

            var plan = new TablePlan(col);
            if (plan.Columns.Count == 0)
            {
                notes.Add($"Collection {Label(col.Name)} has no documents, so its table has only the key column {Label(plan.PrimaryKey)}.");
            }

            if (!plan.Types.ContainsKey(plan.PrimaryKey))
            {
                plan.Columns.Insert(0, plan.PrimaryKey);
                plan.Types[plan.PrimaryKey] = $"VARCHAR({MinKeyLength})";
                plan.BinaryColumns.Add(plan.PrimaryKey);
            }

            plans[col.Name] = plan;
        }

        // 2. The relationships the script can express.
        var links = new List<Link>();
        var seenLinks = new HashSet<(string, string, string, string)>();
        foreach (var rel in relationships)
        {
            var wanted = $"{Label(rel.FromCollection)}.{Label(rel.FieldName)} to {Label(rel.ToCollection)}";

            if (!plans.TryGetValue(rel.FromCollection, out var from))
            {
                notes.Add($"No foreign key from {wanted}: {WhyNoTable(rel.FromCollection, byName)}.");
                continue;
            }

            if (!plans.TryGetValue(rel.ToCollection, out var to))
            {
                notes.Add($"No foreign key from {wanted}: {WhyNoTable(rel.ToCollection, byName)}.");
                continue;
            }

            var toColumn = string.IsNullOrWhiteSpace(rel.ToField) ? to.PrimaryKey : rel.ToField;

            if (!from.Types.ContainsKey(rel.FieldName))
            {
                notes.Add($"No foreign key from {wanted}: no sampled document of {Label(from.Name)} has the field {Label(rel.FieldName)}.");
                continue;
            }

            if (!to.Types.ContainsKey(toColumn))
            {
                notes.Add($"No foreign key from {wanted}: no sampled document of {Label(to.Name)} has the field {Label(toColumn)}.");
                continue;
            }

            if (toColumn != to.PrimaryKey && !to.Source.UniqueFields.Contains(toColumn))
            {
                notes.Add($"No foreign key from {wanted}: {Label(to.Name)}.{Label(toColumn)} is missing or repeated in the sampled documents, and a foreign key needs a unique target.");
                continue;
            }

            if (seenLinks.Add((from.Name, rel.FieldName, to.Name, toColumn)))
            {
                links.Add(new Link(from, rel.FieldName, to, toColumn));
            }
        }

        // 3. Key columns get a type MySQL can index.
        foreach (var plan in plans.Values)
        {
            MakeIndexable(plan, plan.PrimaryKey, isTarget: true, notes);
        }

        foreach (var link in links)
        {
            MakeIndexable(link.To, link.ToColumn, isTarget: true, notes);
            MakeIndexable(link.From, link.FromColumn, isTarget: false, notes);
        }

        // 4. A foreign key column takes the type of the column it points at when the two are not compatible.
        //    Repeated because a column can be both: a target for one link and the foreign key of another.
        var retyped = new Dictionary<(TablePlan Table, string Column), Link>();
        for (var pass = 0; pass <= links.Count; pass++)
        {
            var changed = false;
            foreach (var link in links)
            {
                var targetType = link.To.Types[link.ToColumn];
                if (!Compatible(link.From.Types[link.FromColumn], targetType))
                {
                    link.From.Types[link.FromColumn] = targetType;
                    retyped[(link.From, link.FromColumn)] = link;
                    changed = true;
                }
            }

            if (!changed)
                break;
        }

        links.RemoveAll(link =>
        {
            if (Compatible(link.From.Types[link.FromColumn], link.To.Types[link.ToColumn]))
                return false;

            notes.Add($"No foreign key from {Label(link.From.Name)}.{Label(link.FromColumn)} to {Label(link.To.Name)}: the column points at columns of different types, and it can only have one.");
            return true;
        });

        foreach (var (column, link) in retyped)
        {
            // JSON is what a field gets when its first sampled value was null: there is no type to report.
            // Text that became VARCHAR is the ordinary change for a key, not one made for this link.
            var sampledType = column.Table.Source.Fields.TryGetValue(column.Column, out var bsonType) ? Util.InferMySqlType(bsonType) : "JSON";
            var finalType = column.Table.Types[column.Column];
            if (sampledType == "JSON" || (sampledType == "TEXT" && IsCharacterType(finalType)) || !links.Contains(link))
                continue;

            notes.Add($"{Label(column.Table.Name)}.{Label(column.Column)} holds {sampledType} values in the sampled documents. The column is {finalType}, to match {Label(link.To.Name)}.{Label(link.ToColumn)} that it points at.");
        }

        // 5. A text key compares byte by byte, as it does in MongoDB, where 'abc' and 'ABC' are two keys.
        //    MySQL wants both sides of a foreign key in the same collation, so the collation follows the
        //    links: an ObjectId column joined to a text key gets it too. Columns of ObjectId-only links,
        //    which hold nothing but lower-case hex, stay as they are.
        for (var changed = true; changed;)
        {
            changed = false;
            foreach (var link in links)
            {
                if (!IsCharacterType(link.From.Types[link.FromColumn]) || !IsCharacterType(link.To.Types[link.ToColumn]))
                    continue;

                if (link.From.BinaryColumns.Contains(link.FromColumn) != link.To.BinaryColumns.Contains(link.ToColumn))
                {
                    link.From.BinaryColumns.Add(link.FromColumn);
                    link.To.BinaryColumns.Add(link.ToColumn);
                    changed = true;
                }
            }
        }

        // 6. A referenced column that is not the primary key needs a unique key.
        foreach (var link in links)
        {
            if (link.ToColumn != link.To.PrimaryKey && !link.To.UniqueColumns.Contains(link.ToColumn))
            {
                link.To.UniqueColumns.Add(link.ToColumn);
            }
        }

        // 7. Tables, foreign keys, indexes.
        foreach (var plan in plans.Values)
        {
            output.Tables.Add(GenerateCreateTable(plan));
        }

        var constraintNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var indexed = new HashSet<(string, string)>();
        foreach (var link in links)
        {
            output.ForeignKeys.Add(GenerateForeignKey(link, constraintNames));

            // The primary key and a unique key are indexes already.
            if (link.FromColumn == link.From.PrimaryKey || link.From.UniqueColumns.Contains(link.FromColumn))
                continue;

            if (indexed.Add((link.From.Name, link.FromColumn)))
            {
                output.Indexes.Add(GenerateIndex(link.From.Name, link.FromColumn));
            }
        }

        // 8. Build full script
        var sb = new StringBuilder();

        if (notes.Count > 0)
        {
            sb.AppendLine("-- NOTES");
            foreach (var note in notes)
                sb.AppendLine($"-- {note}");
            sb.AppendLine();
        }

        sb.AppendLine("-- TABLES");
        foreach (var t in output.Tables)
            sb.AppendLine(t.CreateTableSql + "\n");

        sb.AppendLine("-- FOREIGN KEYS");
        foreach (var fk in output.ForeignKeys)
            sb.AppendLine(fk.Sql + "\n");

        sb.AppendLine("-- INDEXES");
        foreach (var idx in output.Indexes)
            sb.AppendLine(idx.Sql + "\n");

        output.FullScript = sb.ToString();

        return output;
    }

    // MySQL can index at most 3072 bytes of a column, which is 768 characters of utf8mb4.
    private const int MaxKeyLength = 768;
    private const int MinKeyLength = 255;
    private const int MaxNameLength = 64;

    // The default collation of utf8mb4 ignores case and accents; this one compares the bytes.
    private const string BinaryCollation = "utf8mb4_bin";

    private sealed class TablePlan
    {
        public TablePlan(CollectionSchema source)
        {
            Source = source;
            PrimaryKey = string.IsNullOrWhiteSpace(source.PrimaryKey) ? "_id" : source.PrimaryKey;
            foreach (var field in source.Fields)
            {
                Columns.Add(field.Key);
                Types[field.Key] = Util.InferMySqlType(field.Value);
            }
        }

        public CollectionSchema Source { get; }
        public string Name => Source.Name;
        public string PrimaryKey { get; }
        public List<string> Columns { get; } = new();
        public Dictionary<string, string> Types { get; } = new(StringComparer.Ordinal);
        public List<string> UniqueColumns { get; } = new();

        // Text key columns, which get the binary collation when they end up with a character type.
        public HashSet<string> BinaryColumns { get; } = new(StringComparer.Ordinal);
    }

    private sealed record Link(TablePlan From, string FromColumn, TablePlan To, string ToColumn);

    private static string WhyNoTable(string collection, Dictionary<string, CollectionSchema> byName) =>
        byName.ContainsKey(collection)
            ? $"{Label(collection)} is an embedded_ collection and gets no table"
            : $"there is no collection {Label(collection)} in this database";

    private static bool IsCharacterType(string sqlType) =>
        sqlType.StartsWith("VARCHAR", StringComparison.Ordinal) || sqlType.StartsWith("CHAR", StringComparison.Ordinal);

    // MySQL accepts a foreign key between character columns of different lengths, but not between other
    // types that differ, such as INT and BIGINT.
    private static bool Compatible(string foreignKeyType, string targetType) =>
        foreignKeyType == targetType || (IsCharacterType(foreignKeyType) && IsCharacterType(targetType));

    private static void MakeIndexable(TablePlan plan, string column, bool isTarget, List<string> notes)
    {
        var type = plan.Types[column];
        if (type != "TEXT" && type != "JSON")
            return;

        var longest = plan.Source.MaxStringLength.GetValueOrDefault(column);
        var length = Math.Clamp(longest, MinKeyLength, MaxKeyLength);
        plan.Types[column] = $"VARCHAR({length})";
        plan.BinaryColumns.Add(column);

        if (longest > MaxKeyLength)
        {
            notes.Add($"{Label(plan.Name)}.{Label(column)} is a key with values of up to {longest} characters. MySQL can index {MaxKeyLength}, so the column is VARCHAR({MaxKeyLength}) and longer values will not fit.");
        }
        else if (type == "JSON" && isTarget)
        {
            notes.Add($"{Label(plan.Name)}.{Label(column)} is a key whose sampled value is not text, a number or an ObjectId. It is stored as VARCHAR({length}).");
        }
    }

    // A name for a comment: quoted, and without anything that could end the comment line.
    private static string Label(string name)
    {
        var sb = new StringBuilder(name.Length + 2);
        sb.Append('\'');
        foreach (var ch in name)
        {
            sb.Append(char.IsControl(ch) || ch is '\u2028' or '\u2029' or '\u0085' ? '?' : ch);
        }

        sb.Append('\'');
        return sb.ToString();
    }

    // MySQL limits the name of a constraint or an index to 64 characters. A longer name is cut and ends
    // with a hash of the whole name, so two long names stay different.
    private static string LimitName(string name)
    {
        if (name.Length <= MaxNameLength)
            return name;

        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..8].ToLowerInvariant();
        var keep = MaxNameLength - hash.Length - 1;
        if (char.IsHighSurrogate(name[keep - 1]))
            keep--;

        return $"{name[..keep]}_{hash}";
    }

    public SqlSchemaOutput GenerateSqlWithOverrides(List<CollectionSchema> collections, List<Relationship> inferred, List<UserRelationshipOverride> overrides)
    {
        var merged = MergeRelationships(inferred, overrides);
        return GenerateSqlFromInference(collections, merged);
    }

    public async Task<List<string>> GenerateInsertStatementsForCollection(string databaseName, string collectionName, CancellationToken cancellationToken = default)
    {
        var statements = new List<string>();

        await foreach (var statement in GenerateInsertStatementsForCollectionStream(databaseName, collectionName, cancellationToken: cancellationToken))
        {
            statements.Add(statement);
        }

        return statements;
    }

    public async IAsyncEnumerable<string> GenerateInsertStatementsForCollectionStream(
        string databaseName,
        string collectionName,
        int batchSize = 100,
        int limit = 1000,
        int rowsPerChunk = 100,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(databaseName))
        {
            throw new ArgumentException("Database name cannot be null or empty.", nameof(databaseName));
        }

        if (string.IsNullOrWhiteSpace(collectionName))
        {
            throw new ArgumentException("Collection name cannot be null or empty.", nameof(collectionName));
        }

        if (batchSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(batchSize), "Batch size must be greater than zero.");
        }

        if (limit <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(limit), "Limit must be greater than zero.");
        }

        if (rowsPerChunk <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(rowsPerChunk), "Rows per chunk must be greater than zero.");
        }

        var db = _connection.Client.GetDatabase(databaseName);
        var collection = db.GetCollection<BsonDocument>(collectionName);
        var filter = new BsonDocument();

        var options = new FindOptions<BsonDocument>
        {
            BatchSize = batchSize,
            Limit = limit
        };

        // Pass 1: discover a deterministic column set using first-seen order.
        var seenColumns = new HashSet<string>(StringComparer.Ordinal);
        var orderedColumns = new List<string>();

        using (IAsyncCursor<BsonDocument> discoveryCursor = await collection.FindAsync(filter, options, cancellationToken))
        {
            while (await discoveryCursor.MoveNextAsync(cancellationToken))
            {
                foreach (BsonDocument document in discoveryCursor.Current)
                {
                    foreach (var element in document.Elements)
                    {
                        if (seenColumns.Add(element.Name))
                        {
                            orderedColumns.Add(element.Name);
                        }
                    }
                }
            }
        }

        if (orderedColumns.Count == 0)
        {
            yield break;
        }

        // Pass 2: emit independently executable INSERT chunks with bounded memory.
        var chunkRows = new List<string>(rowsPerChunk);

        using (IAsyncCursor<BsonDocument> dataCursor = await collection.FindAsync(filter, options, cancellationToken))
        {
            while (await dataCursor.MoveNextAsync(cancellationToken))
            {
                foreach (BsonDocument document in dataCursor.Current)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    var rowValues = new List<string>(orderedColumns.Count);
                    foreach (var column in orderedColumns)
                    {
                        if (document.TryGetValue(column, out var value))
                        {
                            rowValues.Add($"    {ToSqlLiteralPretty(value)}");
                        }
                        else
                        {
                            rowValues.Add("    NULL");
                        }
                    }

                    var rowBlock =
$@"(
{string.Join(",\n", rowValues)}
)";

                    chunkRows.Add(rowBlock);

                    if (chunkRows.Count == rowsPerChunk)
                    {
                        yield return BuildInsertChunk(collectionName, orderedColumns, chunkRows);
                        chunkRows.Clear();
                    }
                }
            }
        }

        if (chunkRows.Count > 0)
        {
            yield return BuildInsertChunk(collectionName, orderedColumns, chunkRows);
        }
    }

    private static string BuildInsertChunk(string collectionName, List<string> columns, List<string> rowBlocks)
    {
        var columnSql = string.Join(",\n", columns.Select(c => $"    {QuoteIdentifier(c)}"));
        var valuesSql = string.Join(",\n", rowBlocks);

        var sb = new StringBuilder();
        sb.AppendLine($"INSERT INTO {QuoteIdentifier(collectionName)} (");
        sb.AppendLine(columnSql);
        sb.AppendLine(") VALUES");
        sb.AppendLine(valuesSql);
        sb.AppendLine(";");

        return sb.ToString();
    }

    private static SqlTableDefinition GenerateCreateTable(TablePlan plan)
    {
        var table = new SqlTableDefinition
        {
            TableName = plan.Name,
            PrimaryKey = plan.PrimaryKey,
            UniqueColumns = [.. plan.UniqueColumns]
        };

        var columnSql = new List<string>();

        foreach (var column in plan.Columns)
        {
            var sqlType = plan.Types[column];
            if (plan.BinaryColumns.Contains(column) && IsCharacterType(sqlType))
            {
                sqlType += $" COLLATE {BinaryCollation}";
            }

            table.Columns.Add(new SqlColumnDefinition
            {
                Name = column,
                SqlType = sqlType,
                IsNullable = column != plan.PrimaryKey
            });

            columnSql.Add(
                $"  {QuoteIdentifier(column)} {sqlType} {(column == plan.PrimaryKey ? "NOT NULL" : "")}"
            );
        }

        columnSql.Add($"  PRIMARY KEY ({QuoteIdentifier(plan.PrimaryKey)})");

        foreach (var column in plan.UniqueColumns)
        {
            var keyName = LimitName($"uq_{plan.Name}_{column}");
            columnSql.Add($"  UNIQUE KEY {QuoteIdentifier(keyName)} ({QuoteIdentifier(column)})");
        }

        table.CreateTableSql =
                $@"CREATE TABLE {QuoteIdentifier(plan.Name)} (
            {string.Join(",\n", columnSql)}
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;";

        return table;
    }

    private static SqlIndexDefinition GenerateIndex(string table, string column)
    {
        var indexName = LimitName($"idx_{table}_{column}");

        return new SqlIndexDefinition
        {
            Table = table,
            Column = column,
            IndexName = indexName,
            Sql = $"CREATE INDEX {QuoteIdentifier(indexName)} ON {QuoteIdentifier(table)}({QuoteIdentifier(column)});"
        };
    }

    private static SqlForeignKeyDefinition GenerateForeignKey(Link link, HashSet<string> usedNames)
    {
        // A constraint name must be unique in the whole database.
        var baseName = $"fk_{link.From.Name}_{link.To.Name}_{link.FromColumn}";
        var fkName = LimitName(baseName);
        for (var n = 2; !usedNames.Add(fkName); n++)
        {
            fkName = LimitName($"{baseName}_{n}");
        }

        // SET NULL needs a column that can be NULL, and the primary key cannot.
        var onDelete = link.FromColumn == link.From.PrimaryKey ? "" : "\n        ON DELETE SET NULL";

        var sql =
            $@"ALTER TABLE {QuoteIdentifier(link.From.Name)}
        ADD CONSTRAINT {QuoteIdentifier(fkName)}
        FOREIGN KEY ({QuoteIdentifier(link.FromColumn)})
        REFERENCES {QuoteIdentifier(link.To.Name)}({QuoteIdentifier(link.ToColumn)}){onDelete};";

        return new SqlForeignKeyDefinition
        {
            FromTable = link.From.Name,
            FromColumn = link.FromColumn,
            ToTable = link.To.Name,
            ToColumn = link.ToColumn,
            ConstraintName = fkName,
            Sql = sql
        };
    }

    private static List<Relationship> MergeRelationships(List<Relationship> inferred, List<UserRelationshipOverride> overrides)
    {
        var result = new List<Relationship>(inferred);

        foreach (var o in overrides)
        {
            // Remove any inferred relationship that conflicts
            result.RemoveAll(r =>
                r.FromCollection == o.FromCollection &&
                r.FieldName == o.FromField);

            // Add the override as a 100% confidence relationship
            result.Add(new Relationship
            {
                FromCollection = o.FromCollection,
                FieldName = o.FromField,
                ToCollection = o.ToCollection,
                ToField = o.ToField,
                Confidence = 1.0
            });
        }

        return result;
    }

    private static string ToSqlLiteralPretty(BsonValue value)
    {
        if (value == null || value.IsBsonNull)
            return "NULL";

        return value.BsonType switch
        {
            BsonType.String => $"'{Escape(value.AsString)}'",
            BsonType.ObjectId => $"'{value.AsObjectId.ToString()}'",
            BsonType.Int32 => value.AsInt32.ToString(Invariant),
            BsonType.Int64 => value.AsInt64.ToString(Invariant),
            BsonType.Double => value.AsDouble.ToString(Invariant),
            BsonType.Decimal128 => value.AsDecimal.ToString(Invariant),
            BsonType.Boolean => value.AsBoolean ? "TRUE" : "FALSE",
            BsonType.DateTime => $"'{value.ToUniversalTime():yyyy-MM-dd HH:mm:ss}'",

            BsonType.Array or BsonType.Document =>
                $"'{Escape(value.ToJson(CompactJsonSettings))}'",

            _ => $"'{Escape(value.ToString() ?? string.Empty)}'"
        };
    }

    private static string Escape(string input)
    {
        if (string.IsNullOrEmpty(input))
            return input;

        var sb = new StringBuilder(input.Length + 16);

        foreach (var ch in input)
        {
            switch (ch)
            {
                case '\'':
                    sb.Append("''");      // SQL single-quote escape
                    break;
                case '\\':
                    sb.Append("\\\\");    // Escape backslash
                    break;
                case '\n':
                    sb.Append("\\n");     // Literal \n
                    break;
                case '\r':
                    sb.Append("\\r");
                    break;
                case '\t':
                    sb.Append("\\t");
                    break;
                default:
                    sb.Append(ch);
                    break;
            }
        }

        return sb.ToString();
    }

    private static string QuoteIdentifier(string identifier)
    {
        return $"`{EscapeIdentifier(identifier)}`";
    }

    private static string EscapeIdentifier(string identifier)
    {
        if (string.IsNullOrWhiteSpace(identifier))
        {
            throw new ArgumentException("SQL identifier cannot be null or whitespace.", nameof(identifier));
        }

        // MySQL identifier escaping: embedded backticks are escaped by doubling.
        return identifier.Replace("`", "``");
    }

}
