using MongoDB.Bson;
using No2SQL.Core;
using No2SQL.Core.Models;
using No2SQL.Sql;
using No2SQL.Sql.Models;

namespace No2SQL.Tests;

/// <summary>
/// The engine behind compare_id_fields_to_ids and generate_sql_schema, tested on documents in memory: which
/// relationships are inferred, and whether the MySQL script built from them can run. The rules under test:
/// a key column never has a type MySQL cannot index, a foreign key column is compatible with the column it
/// points at, that column is the primary key or has a unique key, and nothing in the script names a table
/// or column that the script does not create.
/// </summary>
public sealed class SqlSchemaEngineTests
{
    private static readonly ObjectId[] Ids = [.. Enumerable.Range(1, 9).Select(i => new ObjectId($"65a0000000000000000000{i:x2}"))];

    // What a text key column carries, so that keys compare byte by byte as they do in MongoDB.
    private const string Bin = " COLLATE utf8mb4_bin";

    private static BsonDocument Doc(params (string Name, BsonValue Value)[] fields) =>
        new(fields.Select(f => new BsonElement(f.Name, f.Value)));

    private static List<SampledCollection> Samples(params (string Name, BsonDocument[] Documents)[] collections) =>
        [.. collections.Select(c => SchemaAnalyzer.Sample(c.Name, [.. c.Documents]))];

    private static SqlSchemaOutput Script(List<SampledCollection> samples, params UserRelationshipOverride[] overrides)
    {
        var schemas = SchemaAnalyzer.BuildSchemas(samples);
        var inferred = SchemaAnalyzer.InferRelationships(samples);
        var output = overrides.Length == 0
            ? ScriptGenerator.BuildSqlSchema(schemas, inferred)
            : new ScriptGenerator("mongodb://not-used.invalid").GenerateSqlWithOverrides(schemas, inferred, [.. overrides]);

        AssertRunnable(output);
        return output;
    }

    // What MySQL would refuse, checked on the structured output.
    private static void AssertRunnable(SqlSchemaOutput output)
    {
        var tables = output.Tables.ToDictionary(t => t.TableName);
        string TypeOf(string table, string column) => tables[table].Columns.Single(c => c.Name == column).SqlType;

        foreach (var table in output.Tables)
        {
            Assert.Contains(table.Columns, c => c.Name == table.PrimaryKey);
            Assert.DoesNotMatch("^(TEXT|JSON)", TypeOf(table.TableName, table.PrimaryKey));
            Assert.All(table.UniqueColumns, column => Assert.DoesNotMatch("^(TEXT|JSON)", TypeOf(table.TableName, column)));
        }

        foreach (var fk in output.ForeignKeys)
        {
            Assert.Contains(fk.FromTable, tables.Keys);
            Assert.Contains(fk.ToTable, tables.Keys);

            var from = TypeOf(fk.FromTable, fk.FromColumn);
            var to = TypeOf(fk.ToTable, fk.ToColumn);
            Assert.DoesNotMatch("^(TEXT|JSON)", from);
            Assert.DoesNotMatch("^(TEXT|JSON)", to);
            Assert.True(from == to || (from.StartsWith("VARCHAR") && to.StartsWith("VARCHAR")), $"{fk.ConstraintName}: {from} cannot reference {to}");
            Assert.True(from.EndsWith(Bin) == to.EndsWith(Bin), $"{fk.ConstraintName}: {from} and {to} are not in the same collation");
            Assert.True(tables[fk.ToTable].PrimaryKey == fk.ToColumn || tables[fk.ToTable].UniqueColumns.Contains(fk.ToColumn), $"{fk.ConstraintName}: the target has no unique key");
            Assert.True(fk.ConstraintName.Length <= 64, fk.ConstraintName);
            if (tables[fk.FromTable].PrimaryKey == fk.FromColumn)
            {
                Assert.DoesNotContain("SET NULL", fk.Sql);
            }
        }

        Assert.Equal(output.ForeignKeys.Count, output.ForeignKeys.Select(fk => fk.ConstraintName).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Equal(output.Indexes.Count, output.Indexes.Select(i => (i.Table, i.IndexName)).Distinct().Count());
        Assert.All(output.Indexes, index =>
        {
            Assert.Contains(index.Table, tables.Keys);
            Assert.DoesNotMatch("^(TEXT|JSON)", TypeOf(index.Table, index.Column));
            Assert.True(index.IndexName.Length <= 64, index.IndexName);
        });

        // Every line of a note is a comment, whatever the names in it hold.
        var lines = output.FullScript.Split('\n');
        var tablesAt = Array.IndexOf(lines, "-- TABLES");
        Assert.All(lines.Take(tablesAt).Where(line => line.Length > 0), line => Assert.StartsWith("-- ", line));
        Assert.Equal(output.Notes.Count, Math.Max(0, lines.Take(tablesAt).Count(line => line.Length > 0) - 1));
    }

    private static string Column(SqlSchemaOutput output, string table, string column) =>
        output.Tables.Single(t => t.TableName == table).Columns.Single(c => c.Name == column).SqlType;

    private static string Fk(SqlSchemaOutput output) =>
        string.Join("; ", output.ForeignKeys.Select(fk => $"{fk.FromTable}.{fk.FromColumn} -> {fk.ToTable}.{fk.ToColumn}").Order(StringComparer.Ordinal));

    private static string Links(List<SampledCollection> samples) =>
        string.Join("; ", SchemaAnalyzer.InferRelationships(samples)
            .Select(r => $"{r.FromCollection}.{r.FieldName} -> {r.ToCollection}.{r.ToField ?? "(primary key)"}")
            .Order(StringComparer.Ordinal));

    // Talati's School case (1.2.0 manual check, note 10) in small: a text _id, and a reference to a business key.
    private static List<SampledCollection> School() => Samples(
        ("Teachers",
        [
            Doc(("_id", Ids[0]), ("teacherId", "T001"), ("name", "Ada"), ("departmentId", "D-MATH")),
            Doc(("_id", Ids[1]), ("teacherId", "T002"), ("name", "Grace"), ("departmentId", "D-MATH")),
            Doc(("_id", Ids[2]), ("teacherId", "T003"), ("name", "Alan"), ("departmentId", "D-PHYS")),
        ]),
        ("departments",
        [
            Doc(("_id", "D-MATH"), ("name", "Mathematics"), ("chairTeacherId", "T002")),
            Doc(("_id", "D-PHYS"), ("name", "Physics"), ("chairTeacherId", "T003")),
        ]));

    // ---- relationships ----

    [Fact]
    public void A_reference_to_a_business_key_is_inferred_and_names_the_key()
    {
        var relationships = SchemaAnalyzer.InferRelationships(School());

        var link = Assert.Single(relationships, r => r.FieldName == "chairTeacherId");
        Assert.Equal(("departments", "Teachers", "teacherId", 1.0), (link.FromCollection, link.ToCollection, link.ToField, link.Confidence));
    }

    [Fact]
    public void A_reference_to_the_primary_key_is_inferred_as_before_and_names_no_field()
    {
        var samples = Samples(
            ("authors", [Doc(("_id", Ids[0]), ("name", "A")), Doc(("_id", Ids[1]), ("name", "B"))]),
            ("books",
            [
                Doc(("_id", Ids[2]), ("authorId", Ids[0]), ("editor_id", Ids[1].ToString())),
                Doc(("_id", Ids[3]), ("authorId", Ids[1]), ("editor_id", Ids[5].ToString())),
            ]));

        Assert.Equal("Teachers.departmentId -> departments.(primary key); departments.chairTeacherId -> Teachers.teacherId", Links(School()));
        Assert.Equal("books.authorId -> authors.(primary key); books.editor_id -> authors.(primary key)", Links(samples));
        Assert.Equal(0.5, SchemaAnalyzer.InferRelationships(samples).Single(r => r.FieldName == "editor_id").Confidence);
    }

    [Theory]
    [InlineData("teacherId", "teacherId", "Teachers", true)]
    [InlineData("chairTeacherId", "teacherId", "Teachers", true)]
    [InlineData("advisor_teacher_id", "teacherId", "Teachers", true)]
    [InlineData("chairTeacherId", "teacher_id", "Teachers", true)]
    [InlineData("TEACHER_ID", "teacherId", "Teachers", true)]
    [InlineData("room2TeacherId", "teacherId", "Teachers", true)]
    [InlineData("floorId", "buildingId", "Buildings", false)]
    [InlineData("borderId", "orderId", "Orders", false)]
    [InlineData("reorderId", "orderId", "Orders", false)]
    [InlineData("orderIdentity", "orderId", "Orders", false)]
    [InlineData("userId", "id", "users", true)]
    [InlineData("author_user_id", "ID", "users", true)]
    [InlineData("categoryId", "id", "Categories", true)]
    [InlineData("superuserId", "id", "users", false)]
    [InlineData("accountId", "id", "users", false)]
    public void The_name_of_a_field_says_whether_it_points_at_a_key(string field, string key, string collection, bool expected) =>
        Assert.Equal(expected, SchemaAnalyzer.NameRefersToKey(field, key, collection));

    [Theory]
    [InlineData("teacherId", "Teachers", true)]
    [InlineData("teacher_id", "teachers", true)]
    [InlineData("TeacherID", "Teachers", true)]
    [InlineData("teachersId", "Teachers", true)]
    [InlineData("categoryId", "Categories", true)]
    [InlineData("classId", "Classes", true)]
    [InlineData("studentProfileId", "student_profiles", true)]
    [InlineData("studentId", "Lockers", false)]
    [InlineData("departmentId", "Teachers", false)]
    [InlineData("_id", "Teachers", false)]
    [InlineData("teacher", "Teachers", false)]
    public void A_key_is_named_after_its_collection(string field, string collection, bool expected) =>
        Assert.Equal(expected, SchemaAnalyzer.IsNamedAfterCollection(field, collection));

    [Fact]
    public void Matching_values_alone_do_not_make_a_link_to_a_business_key()
    {
        // floorId 1..3 are all found among buildingId 1..4, and studentId is unique in Lockers too.
        var samples = Samples(
            ("Buildings", [.. Enumerable.Range(1, 4).Select(i => Doc(("_id", Ids[i]), ("buildingId", i)))]),
            ("Rooms", [.. Enumerable.Range(1, 3).Select(i => Doc(("_id", Ids[i + 4]), ("buildingId", (long)i), ("floorId", i)))]),
            ("Students", [Doc(("_id", Ids[0]), ("studentId", "S1")), Doc(("_id", Ids[1]), ("studentId", "S2"))]),
            ("Lockers", [Doc(("_id", Ids[2]), ("studentId", "S1")), Doc(("_id", Ids[3]), ("studentId", "S2"))]),
            ("Enrollments", [Doc(("_id", Ids[4]), ("studentId", "S1")), Doc(("_id", Ids[5]), ("studentId", "S1"))]));

        Assert.Equal(
            "Enrollments.studentId -> Students.studentId; Lockers.studentId -> Students.studentId; Rooms.buildingId -> Buildings.buildingId",
            Links(samples));
    }

    [Theory]
    [InlineData("repeated")]
    [InlineData("missing")]
    [InlineData("null")]
    [InlineData("array")]
    public void A_field_that_does_not_identify_every_document_is_not_a_key(string flaw)
    {
        var second = flaw switch
        {
            "repeated" => Doc(("_id", Ids[1]), ("teacherId", "T001")),
            "missing" => Doc(("_id", Ids[1])),
            "null" => Doc(("_id", Ids[1]), ("teacherId", BsonNull.Value)),
            _ => Doc(("_id", Ids[1]), ("teacherId", new BsonArray { "T002" })),
        };
        var samples = Samples(
            ("Teachers", [Doc(("_id", Ids[0]), ("teacherId", "T001")), second]),
            ("departments", [Doc(("_id", "D1"), ("chairTeacherId", "T001"))]));

        Assert.Empty(samples[0].AlternateKeys);
        Assert.Equal("", Links(samples));
    }

    [Fact]
    public void A_name_that_points_at_a_key_is_not_a_link_when_no_value_matches()
    {
        var samples = Samples(
            ("Teachers", [Doc(("_id", Ids[0]), ("teacherId", "T001"))]),
            ("departments", [Doc(("_id", "D1"), ("chairTeacherId", "someone else"))]));

        Assert.Equal("", Links(samples));
    }

    [Fact]
    public void A_plain_id_field_is_a_key_for_fields_named_after_the_collection()
    {
        var samples = Samples(
            ("users", [Doc(("_id", Ids[0]), ("id", 1)), Doc(("_id", Ids[1]), ("id", 2)), Doc(("_id", Ids[2]), ("id", 3))]),
            ("orders", [Doc(("_id", Ids[3]), ("userId", 2), ("itemId", 3)), Doc(("_id", Ids[4]), ("userId", 3), ("itemId", 1))]));

        Assert.Equal("orders.userId -> users.id", Links(samples));
    }

    [Fact]
    public void The_primary_key_wins_when_it_matches_as_well_as_a_business_key()
    {
        var samples = Samples(
            ("Buildings", [Doc(("_id", 1), ("buildingId", 1)), Doc(("_id", 2), ("buildingId", 2))]),
            ("Rooms", [Doc(("_id", Ids[0]), ("buildingId", 1)), Doc(("_id", Ids[1]), ("buildingId", 2))]));

        Assert.Equal("Rooms.buildingId -> Buildings.(primary key)", Links(samples));
    }

    [Fact]
    public void A_numbered_primary_key_is_linked_only_by_a_field_named_after_its_collection()
    {
        // Violet's QA case: statusId 1..3 is found among the _id values of every collection numbered from 1.
        var samples = Samples(
            ("Statuses", [.. Enumerable.Range(1, 3).Select(i => Doc(("_id", i), ("label", $"s{i}")))]),
            ("Visits", [.. Enumerable.Range(1, 6).Select(i => Doc(("_id", i), ("previousStatusId", 1 + (i % 3))))]),
            ("hugeRefs", [Doc(("_id", 1L)), Doc(("_id", 2L))]),
            ("ratings", [Doc(("_id", 1.0)), Doc(("_id", 2.0)), Doc(("_id", 3.0))]),
            ("prices", [Doc(("_id", new BsonDecimal128(1m))), Doc(("_id", new BsonDecimal128(3m)))]),
            ("Boxes", [.. Enumerable.Range(1, 3).Select(i => Doc(("_id", Ids[i]), ("statusId", i), ("status_id", (long)i), ("ownerId", i)))]));

        Assert.Equal(
            "Boxes.statusId -> Statuses.(primary key); Boxes.status_id -> Statuses.(primary key); Visits.previousStatusId -> Statuses.(primary key)",
            Links(samples));
        Assert.All(SchemaAnalyzer.InferRelationships(samples), link => Assert.Equal(1.0, link.Confidence));
    }

    [Fact]
    public void A_primary_key_that_is_not_a_number_is_linked_by_its_values_alone_as_before()
    {
        var samples = Samples(
            ("users", [Doc(("_id", Ids[0])), Doc(("_id", Ids[1]))]),
            ("plans", [Doc(("_id", "free")), Doc(("_id", "pro"))]),
            ("notes", [Doc(("_id", Ids[2]), ("ownerId", Ids[0]), ("tierId", "pro"), ("reviewerId", Ids[1].ToString()))]));

        Assert.Equal(
            "notes.ownerId -> users.(primary key); notes.reviewerId -> users.(primary key); notes.tierId -> plans.(primary key)",
            Links(samples));
    }

    [Fact]
    public void Only_the_numbers_among_mixed_primary_key_values_need_the_name()
    {
        // tagId holds 1, 2, "red" and "blue"; labels._id holds 1, 2 and "red".
        var samples = Samples(
            ("labels", [Doc(("_id", 1)), Doc(("_id", 2)), Doc(("_id", "red"))]),
            ("tags", [Doc(("_id", 1)), Doc(("_id", 2)), Doc(("_id", "red"))]),
            ("posts", [Doc(("_id", Ids[0]), ("tagId", 1)), Doc(("_id", Ids[1]), ("tagId", 2)), Doc(("_id", Ids[2]), ("tagId", "red")), Doc(("_id", Ids[3]), ("tagId", "blue"))]));

        var links = SchemaAnalyzer.InferRelationships(samples).ToDictionary(r => r.ToCollection, r => r.Confidence);

        Assert.Equal(0.25, links["labels"]);   // "red" only: the name does not point at labels
        Assert.Equal(0.75, links["tags"]);     // 1, 2 and "red"
    }

    [Fact]
    public void A_numbered_key_field_of_a_collection_without_an_id_field_is_linked_by_its_own_name_too()
    {
        // Not a real MongoDB collection (those always have _id), but the analysis accepts such documents.
        var samples = Samples(
            ("Staff", [Doc(("employeeId", 1), ("name", "A")), Doc(("employeeId", 2), ("name", "B"))]),
            ("Tasks", [Doc(("_id", Ids[0]), ("employeeId", 1), ("reviewerEmployeeId", 2), ("roomId", 2))]));

        Assert.Equal("Tasks.employeeId -> Staff.(primary key); Tasks.reviewerEmployeeId -> Staff.(primary key)", Links(samples));
    }

    [Fact]
    public void An_embedded_collection_is_never_a_target()
    {
        var samples = Samples(
            ("Terms", [Doc(("_id", Ids[0]), ("termId", "2026A"))]),
            ("embedded_terms", [Doc(("_id", Ids[1]), ("termId", "2026A"))]),
            ("embedded_grades", [Doc(("_id", Ids[2]), ("termId", "2026A"), ("otherId", Ids[1]))]));

        Assert.Equal("embedded_grades.termId -> Terms.termId; embedded_terms.termId -> Terms.termId", Links(samples));
    }

    // ---- the script ----

    [Fact]
    public void A_text_primary_key_and_a_business_key_reference_give_a_script_that_can_run()
    {
        var output = Script(School());

        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "departments", "_id"));
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "departments", "chairTeacherId"));
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "Teachers", "teacherId"));
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "Teachers", "departmentId"));
        Assert.Equal("VARCHAR(24)", Column(output, "Teachers", "_id"));
        Assert.Equal("TEXT", Column(output, "Teachers", "name"));
        Assert.Equal("TEXT", Column(output, "departments", "name"));

        Assert.Equal("Teachers.departmentId -> departments._id; departments.chairTeacherId -> Teachers.teacherId", Fk(output));
        Assert.Equal(["teacherId"], output.Tables.Single(t => t.TableName == "Teachers").UniqueColumns);
        Assert.Contains("  `_id` VARCHAR(255) COLLATE utf8mb4_bin NOT NULL", output.FullScript);
        Assert.Contains("  `chairTeacherId` VARCHAR(255) COLLATE utf8mb4_bin ,", output.FullScript);
        Assert.Contains("  `_id` VARCHAR(24) NOT NULL", output.FullScript);
        Assert.Contains("  UNIQUE KEY `uq_Teachers_teacherId` (`teacherId`)", output.FullScript);
        Assert.Contains("REFERENCES `Teachers`(`teacherId`)\n        ON DELETE SET NULL;", output.FullScript.ReplaceLineEndings("\n"));
        Assert.DoesNotContain("TEXT NOT NULL", output.FullScript);
        Assert.Empty(output.Notes);
        Assert.StartsWith("-- TABLES", output.FullScript);
    }

    [Theory]
    [InlineData(10, "VARCHAR(255)", false)]
    [InlineData(255, "VARCHAR(255)", false)]
    [InlineData(300, "VARCHAR(300)", false)]
    [InlineData(768, "VARCHAR(768)", false)]
    [InlineData(1000, "VARCHAR(768)", true)]
    public void A_text_key_is_as_long_as_the_longest_sampled_value_within_what_MySQL_can_index(int length, string expected, bool noted)
    {
        var samples = Samples(("things", [Doc(("_id", "a"), ("label", new string('y', 2000))), Doc(("_id", new string('x', length)))]));

        var output = Script(samples);

        Assert.Equal(expected + Bin, Column(output, "things", "_id"));
        Assert.Equal("TEXT", Column(output, "things", "label"));
        Assert.Equal(noted ? 1 : 0, output.Notes.Count);
        if (noted)
        {
            Assert.Equal("'things'.'_id' is a key with values of up to 1000 characters. MySQL can index 768, so the column is VARCHAR(768) and longer values will not fit.", output.Notes[0]);
            Assert.StartsWith("-- NOTES\n-- 'things'.'_id' is a key", output.FullScript.ReplaceLineEndings("\n"));
        }
    }

    [Fact]
    public void Text_keys_that_differ_only_by_case_or_accent_stay_different_keys()
    {
        // Violet's QA case: MongoDB keeps abc, ABC, resume and résumé apart; MySQL's default collation does not (error 1062).
        var samples = Samples(
            ("codes", [Doc(("_id", "abc"), ("label", "x")), Doc(("_id", "ABC"), ("label", "x")), Doc(("_id", "resume")), Doc(("_id", "résumé"))]),
            ("Tags", [Doc(("_id", Ids[0]), ("tagId", "go")), Doc(("_id", Ids[1]), ("tagId", "Go"))]),
            ("uses", [Doc(("_id", Ids[2]), ("codeId", "ABC"), ("tagId", "Go"), ("note", "n")), Doc(("_id", Ids[3]), ("codeId", "résumé"), ("tagId", "go"))]));

        var output = Script(samples);

        Assert.Equal("uses.codeId -> codes._id; uses.tagId -> Tags.tagId", Fk(output));
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "codes", "_id"));       // a primary key
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "Tags", "tagId"));      // a unique key
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "uses", "codeId"));     // foreign key columns
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "uses", "tagId"));
        Assert.Contains("  `tagId` VARCHAR(255) COLLATE utf8mb4_bin ,", output.FullScript);
        Assert.Contains("  `_id` VARCHAR(255) COLLATE utf8mb4_bin NOT NULL,", output.FullScript);

        // Not keys: ordinary text, and ObjectId keys that no text key is joined to.
        Assert.Equal("TEXT", Column(output, "codes", "label"));
        Assert.Equal("TEXT", Column(output, "uses", "note"));
        Assert.Equal("VARCHAR(24)", Column(output, "Tags", "_id"));
        Assert.Equal("VARCHAR(24)", Column(output, "uses", "_id"));
        Assert.Empty(output.Notes);
    }

    [Fact]
    public void ObjectId_keys_and_number_keys_are_declared_as_before()
    {
        var samples = Samples(
            ("users", [Doc(("_id", Ids[0])), Doc(("_id", Ids[1]))]),
            ("Statuses", [Doc(("_id", 1)), Doc(("_id", 2))]),
            ("orders", [Doc(("_id", Ids[2]), ("userId", Ids[0]), ("statusId", 2)), Doc(("_id", Ids[3]), ("userId", Ids[1]), ("statusId", 1))]));

        var output = Script(samples);

        Assert.Equal("orders.statusId -> Statuses._id; orders.userId -> users._id", Fk(output));
        Assert.DoesNotContain("COLLATE", output.FullScript);
        Assert.Equal(("VARCHAR(24)", "VARCHAR(24)", "INT", "INT"),
            (Column(output, "users", "_id"), Column(output, "orders", "userId"), Column(output, "Statuses", "_id"), Column(output, "orders", "statusId")));
    }

    [Fact]
    public void The_collation_of_a_text_key_follows_every_foreign_key_it_is_joined_by()
    {
        // logs.roomRef is text and points at the ObjectId key of rooms; so do desks.roomId and, through
        // desks._id, chairs.deskId. Every column of that chain has to be in one collation.
        var samples = Samples(
            ("rooms", [Doc(("_id", Ids[0])), Doc(("_id", Ids[1]))]),
            ("desks", [Doc(("_id", Ids[2]), ("roomId", Ids[0])), Doc(("_id", Ids[3]), ("roomId", Ids[1]))]),
            ("chairs", [Doc(("_id", Ids[4]), ("deskId", Ids[2]))]),
            ("lamps", [Doc(("_id", Ids[5]), ("chairId", Ids[4]))]),
            ("logs", [Doc(("_id", Ids[6]), ("roomRefId", Ids[1].ToString()))]));

        var output = Script(samples);

        Assert.Equal("chairs.deskId -> desks._id; desks.roomId -> rooms._id; lamps.chairId -> chairs._id; logs.roomRefId -> rooms._id", Fk(output));
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "logs", "roomRefId"));
        Assert.Equal("VARCHAR(24)" + Bin, Column(output, "rooms", "_id"));
        Assert.Equal("VARCHAR(24)" + Bin, Column(output, "desks", "roomId"));

        // Not joined to the text column by any foreign key.
        Assert.Equal("VARCHAR(24)", Column(output, "desks", "_id"));
        Assert.Equal("VARCHAR(24)", Column(output, "chairs", "deskId"));
        Assert.Equal("VARCHAR(24)", Column(output, "lamps", "chairId"));
        Assert.Equal("VARCHAR(24)", Column(output, "logs", "_id"));
    }

    [Fact]
    public void A_column_joined_to_text_keys_on_both_sides_carries_the_collation_along()
    {
        // B.aId is a foreign key to the text key of A and, as a unique key, the target of C.ref.
        var samples = Samples(
            ("A", [Doc(("_id", "a1")), Doc(("_id", "a2"))]),
            ("B", [Doc(("_id", Ids[0]), ("aId", "a1")), Doc(("_id", Ids[1]), ("aId", "a2"))]),
            ("C", [Doc(("_id", Ids[2]), ("ref", Ids[0])), Doc(("_id", Ids[3]), ("ref", Ids[1]))]),
            ("D", [Doc(("_id", Ids[4]), ("cRef", Ids[2]))]));

        var output = Script(samples,
            new UserRelationshipOverride { FromCollection = "C", FromField = "ref", ToCollection = "B", ToField = "_id" },
            new UserRelationshipOverride { FromCollection = "B", FromField = "_id", ToCollection = "A", ToField = "_id" },
            new UserRelationshipOverride { FromCollection = "D", FromField = "cRef", ToCollection = "C", ToField = "ref" });

        Assert.Equal("B._id -> A._id; B.aId -> A._id; C.ref -> B._id; D.cRef -> C.ref", Fk(output));
        Assert.All(new[] { ("A", "_id"), ("B", "_id"), ("B", "aId"), ("C", "ref"), ("D", "cRef") },
            column => Assert.EndsWith(Bin, Column(output, column.Item1, column.Item2)));
        Assert.Equal("VARCHAR(24)", Column(output, "C", "_id"));
        Assert.Equal("VARCHAR(24)", Column(output, "D", "_id"));
    }

    [Fact]
    public void A_text_column_that_takes_a_number_type_carries_no_collation()
    {
        var samples = Samples(
            ("Statuses", [Doc(("_id", 1)), Doc(("_id", 2))]),
            ("orders", [Doc(("_id", Ids[0]), ("statusId", "1")), Doc(("_id", Ids[1]), ("statusId", "2"))]));

        var output = Script(samples);

        Assert.Equal("orders.statusId -> Statuses._id", Fk(output));
        Assert.Equal("INT", Column(output, "orders", "statusId"));
        Assert.DoesNotContain("COLLATE", output.FullScript);
    }

    [Fact]
    public void A_foreign_key_column_takes_the_type_of_the_column_it_points_at()
    {
        var samples = Samples(
            ("Buildings", [Doc(("_id", Ids[0]), ("buildingId", 1)), Doc(("_id", Ids[1]), ("buildingId", 2))]),
            ("Rooms", [Doc(("_id", Ids[2]), ("buildingId", 1L)), Doc(("_id", Ids[3]), ("buildingId", 2L))]),
            ("Labs", [Doc(("_id", Ids[4]), ("buildingId", 2.0)), Doc(("_id", Ids[5]), ("buildingId", "1"))]),
            ("Offices", [Doc(("_id", Ids[6]), ("buildingId", BsonNull.Value)), Doc(("_id", Ids[7]), ("buildingId", 2))]));

        var output = Script(samples);

        Assert.Equal("INT", Column(output, "Buildings", "buildingId"));
        Assert.Equal("INT", Column(output, "Rooms", "buildingId"));
        Assert.Equal("INT", Column(output, "Labs", "buildingId"));
        Assert.Equal("INT", Column(output, "Offices", "buildingId"));
        Assert.Equal(3, output.ForeignKeys.Count);
        Assert.Equal(
            [
                "'Rooms'.'buildingId' holds BIGINT values in the sampled documents. The column is INT, to match 'Buildings'.'buildingId' that it points at.",
                "'Labs'.'buildingId' holds DOUBLE values in the sampled documents. The column is INT, to match 'Buildings'.'buildingId' that it points at.",
            ],
            output.Notes);
    }

    [Fact]
    public void A_reference_stored_as_text_can_point_at_an_ObjectId_key()
    {
        var samples = Samples(
            ("Rooms", [Doc(("_id", Ids[0])), Doc(("_id", Ids[1]))]),
            ("Courses", [Doc(("_id", Ids[2]), ("roomId", Ids[0].ToString())), Doc(("_id", Ids[3]), ("roomId", Ids[1].ToString()))]));

        var output = Script(samples);

        // MySQL wants both sides in one collation (error 3780 otherwise), so the ObjectId key follows the text column.
        Assert.Equal("VARCHAR(24)" + Bin, Column(output, "Rooms", "_id"));
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "Courses", "roomId"));
        Assert.Equal("VARCHAR(24)", Column(output, "Courses", "_id"));
        Assert.Equal("Courses.roomId -> Rooms._id", Fk(output));
    }

    [Fact]
    public void A_relationship_you_supply_points_at_the_field_you_name()
    {
        var samples = Samples(
            ("staff", [Doc(("_id", Ids[0]), ("badge", "B1"), ("team", "x")), Doc(("_id", Ids[1]), ("badge", "B2"), ("team", "x"))]),
            ("visits", [Doc(("_id", Ids[2]), ("host", "B2"), ("team", "x"))]));

        var output = Script(samples, new UserRelationshipOverride { FromCollection = "visits", FromField = "host", ToCollection = "staff", ToField = "badge" });

        Assert.Equal("visits.host -> staff.badge", Fk(output));
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "visits", "host"));
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "staff", "badge"));
        Assert.Equal("TEXT", Column(output, "staff", "team"));
        Assert.Contains("UNIQUE KEY `uq_staff_badge` (`badge`)", output.FullScript);
        Assert.Empty(output.Notes);
    }

    [Fact]
    public void A_relationship_you_supply_replaces_the_inferred_one_on_the_same_field()
    {
        var output = Script(School(), new UserRelationshipOverride { FromCollection = "departments", FromField = "chairTeacherId", ToCollection = "Teachers", ToField = "_id" });

        Assert.Equal("Teachers.departmentId -> departments._id; departments.chairTeacherId -> Teachers._id", Fk(output));
        Assert.Empty(output.Tables.Single(t => t.TableName == "Teachers").UniqueColumns);
    }

    [Theory]
    [InlineData("visits", "host", "staff", "team", "No foreign key from 'visits'.'host' to 'staff': 'staff'.'team' is missing or repeated in the sampled documents, and a foreign key needs a unique target.")]
    [InlineData("visits", "host", "staff", "nope", "No foreign key from 'visits'.'host' to 'staff': no sampled document of 'staff' has the field 'nope'.")]
    [InlineData("visits", "nope", "staff", "badge", "No foreign key from 'visits'.'nope' to 'staff': no sampled document of 'visits' has the field 'nope'.")]
    [InlineData("visits", "host", "nobody", "badge", "No foreign key from 'visits'.'host' to 'nobody': there is no collection 'nobody' in this database.")]
    [InlineData("nobody", "host", "staff", "badge", "No foreign key from 'nobody'.'host' to 'staff': there is no collection 'nobody' in this database.")]
    [InlineData("visits", "host", "embedded_staff", "_id", "No foreign key from 'visits'.'host' to 'embedded_staff': 'embedded_staff' is an embedded_ collection and gets no table.")]
    public void A_relationship_the_script_cannot_express_is_left_out_and_noted(string from, string field, string to, string toField, string note)
    {
        var samples = Samples(
            ("staff", [Doc(("_id", Ids[0]), ("badge", "B1"), ("team", "x")), Doc(("_id", Ids[1]), ("badge", "B2"), ("team", "x"))]),
            ("embedded_staff", [Doc(("_id", Ids[3]))]),
            ("visits", [Doc(("_id", Ids[2]), ("host", "B2"))]));

        var output = Script(samples, new UserRelationshipOverride { FromCollection = from, FromField = field, ToCollection = to, ToField = toField });

        Assert.Empty(output.ForeignKeys);
        Assert.Empty(output.Indexes);
        Assert.Equal([note], output.Notes);
        Assert.Contains($"-- NOTES\n-- {note}\n\n-- TABLES\n", output.FullScript.ReplaceLineEndings("\n"));
        Assert.Equal(["staff", "visits"], output.Tables.Select(t => t.TableName).Order());
    }

    [Fact]
    public void A_link_from_an_embedded_collection_gets_a_note_and_no_statement()
    {
        var samples = Samples(
            ("Terms", [Doc(("_id", Ids[0]))]),
            ("embedded_grades", [Doc(("_id", Ids[1]), ("termId", Ids[0]))]));

        var output = Script(samples);

        Assert.Equal(["No foreign key from 'embedded_grades'.'termId' to 'Terms': 'embedded_grades' is an embedded_ collection and gets no table."], output.Notes);
        Assert.DoesNotContain("`embedded_grades`", output.FullScript);
    }

    [Fact]
    public void A_collection_without_documents_gets_a_table_with_a_key_column()
    {
        var output = Script(Samples(("empty", []), ("embedded_empty", [])));

        var table = Assert.Single(output.Tables);
        Assert.Equal(("empty", "_id", "VARCHAR(255)" + Bin), (table.TableName, table.PrimaryKey, table.Columns.Single().SqlType));
        Assert.Contains("`_id` VARCHAR(255) COLLATE utf8mb4_bin NOT NULL,\n  PRIMARY KEY (`_id`)", table.CreateTableSql.ReplaceLineEndings("\n"));
        Assert.Equal(["Collection 'empty' has no documents, so its table has only the key column '_id'."], output.Notes);
    }

    [Fact]
    public void The_key_column_of_a_collection_without_documents_can_carry_a_relationship_you_supply()
    {
        var samples = Samples(("counters", [Doc(("_id", 1)), Doc(("_id", 2))]), ("empty", []));

        var output = Script(samples, new UserRelationshipOverride { FromCollection = "empty", FromField = "_id", ToCollection = "counters", ToField = "_id" });

        Assert.Equal("empty._id -> counters._id", Fk(output));
        Assert.Equal("INT", Column(output, "empty", "_id"));
        Assert.Equal(["Collection 'empty' has no documents, so its table has only the key column '_id'."], output.Notes);
    }

    [Fact]
    public void A_key_that_is_a_document_is_stored_as_text_and_noted()
    {
        var samples = Samples(("totals", [Doc(("_id", new BsonDocument { { "year", 2026 }, { "month", 1 } }), ("sum", 5))]));

        var output = Script(samples);

        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "totals", "_id"));
        Assert.Equal(["'totals'.'_id' is a key whose sampled value is not text, a number or an ObjectId. It is stored as VARCHAR(255)."], output.Notes);
    }

    [Fact]
    public void Names_of_constraints_and_indexes_stay_within_64_characters_and_stay_different()
    {
        var parent = "parent_" + new string('p', 40);
        var childA = "child_" + new string('c', 40) + "_a";
        var childB = "child_" + new string('c', 40) + "_b";
        var samples = Samples(
            (parent, [Doc(("_id", Ids[0]), ("code", "P1")), Doc(("_id", Ids[1]), ("code", "P2"))]),
            (childA, [Doc(("_id", Ids[2]), ("parentId", Ids[0]), ("parentCode", "P1"))]),
            (childB, [Doc(("_id", Ids[3]), ("parentId", Ids[1]), ("parentCode", "P2"))]));

        var output = Script(
            samples,
            new UserRelationshipOverride { FromCollection = childA, FromField = "parentCode", ToCollection = parent, ToField = "code" },
            new UserRelationshipOverride { FromCollection = childB, FromField = "parentCode", ToCollection = parent, ToField = "code" });

        Assert.Equal(4, output.ForeignKeys.Count);
        Assert.Equal(4, output.Indexes.Count);
        Assert.All(output.ForeignKeys, fk => Assert.Equal(64, fk.ConstraintName.Length));
        Assert.Equal(8, output.ForeignKeys.Select(fk => fk.ConstraintName).Concat(output.Indexes.Select(i => i.IndexName)).Distinct().Count());
        Assert.All(output.ForeignKeys, fk => Assert.Matches("^fk_child_c{40}_[ab]_par_[0-9a-f]{8}$", fk.ConstraintName));
        Assert.Matches("UNIQUE KEY `uq_parent_p+_code` \\(`code`\\)", output.FullScript);
        Assert.All(output.FullScript.Split('`').Where((_, i) => i % 2 == 1), name => Assert.True(name.Length <= 64 || name == parent || name == childA || name == childB, name));
    }

    [Fact]
    public void A_column_gets_one_index_however_many_collections_it_points_at()
    {
        var samples = Samples(
            ("cats", [Doc(("_id", "x1"))]),
            ("dogs", [Doc(("_id", "x1"))]),
            ("visits", [Doc(("_id", Ids[0]), ("petId", "x1"))]));

        var output = Script(samples);

        Assert.Equal("visits.petId -> cats._id; visits.petId -> dogs._id", Fk(output));
        Assert.Equal(["idx_visits_petId"], output.Indexes.Select(i => i.IndexName));
    }

    [Fact]
    public void A_column_that_points_at_keys_of_different_types_keeps_one_foreign_key()
    {
        var samples = Samples(
            ("cats", [Doc(("_id", 1))]),
            ("dogs", [Doc(("_id", "1"))]),
            ("visits", [Doc(("_id", Ids[0]), ("catId", "1"))]));

        var output = Script(samples);

        Assert.Equal("visits.catId -> dogs._id", Fk(output));
        Assert.Equal("VARCHAR(255)" + Bin, Column(output, "visits", "catId"));
        Assert.Equal(["No foreign key from 'visits'.'catId' to 'cats': the column points at columns of different types, and it can only have one."], output.Notes);
    }

    [Fact]
    public void A_foreign_key_on_the_primary_key_does_not_set_it_to_null()
    {
        var samples = Samples(
            ("people", [Doc(("_id", Ids[0])), Doc(("_id", Ids[1]))]),
            ("profiles", [Doc(("_id", Ids[0]), ("bio", "x"))]));

        var output = Script(samples, new UserRelationshipOverride { FromCollection = "profiles", FromField = "_id", ToCollection = "people", ToField = "_id" });

        var fk = Assert.Single(output.ForeignKeys);
        Assert.EndsWith("REFERENCES `people`(`_id`);", fk.Sql);
        Assert.Empty(output.Indexes);
    }

    [Fact]
    public void A_name_cannot_end_the_comment_line_of_a_note()
    {
        var hostile = "x\nDROP TABLE `staff`;\r--\u2028";
        var samples = Samples(("staff", [Doc(("_id", Ids[0]))]));

        var output = Script(samples, new UserRelationshipOverride { FromCollection = hostile, FromField = "a\nb", ToCollection = "staff", ToField = "_id" });

        var note = Assert.Single(output.Notes);
        Assert.Equal("No foreign key from 'x?DROP TABLE `staff`;?--?'.'a?b' to 'staff': there is no collection 'x?DROP TABLE `staff`;?--?' in this database.", note);
        Assert.DoesNotContain(output.FullScript.ReplaceLineEndings("\n").Split('\n'), line => line.StartsWith("DROP", StringComparison.Ordinal));
    }
}
