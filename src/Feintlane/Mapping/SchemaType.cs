namespace Feintlane.Mapping;

/// <summary>The JSON type a schema describes. <see cref="Unknown"/> when the document does not say.</summary>
internal enum SchemaType
{
    Unknown,
    String,
    Integer,
    Number,
    Boolean,
    Array,
    Object
}
