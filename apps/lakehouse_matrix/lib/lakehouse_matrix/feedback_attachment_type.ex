defmodule LakehouseMatrix.FeedbackAttachmentType do
  @moduledoc false

  def detect("file", _), do: "application/octet-stream"
  def detect("image", <<137, "PNG", 13, 10, 26, 10, _::binary>>), do: "image/png"
  def detect("image", <<255, 216, 255, _::binary>>), do: "image/jpeg"

  def detect("image", <<"GIF", version::binary-size(3), _::binary>>)
      when version in ["87a", "89a"],
      do: "image/gif"

  def detect("image", <<"RIFF", _::32, "WEBP", _::binary>>), do: "image/webp"

  def detect("image", <<_::32, "ftyp", brand::binary-size(4), _::binary>>)
      when brand in ["avif", "avis"],
      do: "image/avif"

  def detect("image", <<_::32, "ftyp", brand::binary-size(4), _::binary>>)
      when brand in ["heic", "heix", "mif1"],
      do: "image/heic"

  def detect("video", <<_::32, "ftypqt  ", _::binary>>), do: "video/quicktime"

  def detect("video", <<_::32, "ftyp", brand::binary-size(4), _::binary>>)
      when brand in [
             "isom",
             "iso2",
             "iso4",
             "iso5",
             "iso6",
             "mp41",
             "mp42",
             "avc1",
             "dash",
             "M4V "
           ],
      do: "video/mp4"

  def detect("video", <<26, 69, 223, 163, header::binary>>) do
    sample = binary_part(header, 0, min(byte_size(header), 128))

    cond do
      :binary.match(sample, <<0x42, 0x82, 0x84, "webm">>) != :nomatch -> "video/webm"
      :binary.match(sample, <<0x42, 0x82, 0x88, "matroska">>) != :nomatch -> "video/x-matroska"
      true -> :invalid_attachment
    end
  end

  def detect("video", <<"RIFF", _::32, "AVI ", _::binary>>), do: "video/x-msvideo"
  def detect("video", <<0, 0, 1, 0xBA, _::binary>>), do: "video/mpeg"
  def detect(_, _), do: :invalid_attachment
end
