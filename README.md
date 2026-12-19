# EA BIG Extractor

Choose one EXE. Both include Python and PyQt5. No installation is needed. For FC Online filenames, place **FCO4-Hashes.ini** next to the EXE or select it with **Browse**.

<p align="center">
<img width="500" alt="image" src="https://github.com/user-attachments/assets/22f385d5-6be4-44e5-ad07-bfab318c12f7" />
</p>

| File | Intended system | Oodle DLL example |
| --- | --- | --- |
| **BigExtractor.exe** | 64-bit Windows 10 or 11, bundled Python 3.14 | oo2core_9_win64.dll |
| **BigExtractor-Win7-x86.exe** | 32-bit Windows or older systems, bundled Python 3.8 | oo2core_4_win32.dll |
| **BigExtractor.py** | Editable source for either build | Match the Python process bitness |

The x86 build targets Windows 7 SP1 using 32-bit Python 3.8 and Qt 5.15.2. It was tested as a 32-bit process on a modern Windows host. Windows 7 itself was unavailable for verification. For large archives on a current 64-bit system, prefer the x64 EXE. Both EXEs can share a folder.

## Extract files

1. Keep **Automatic** for mixed batches, or select a game profile. The profile applies only to encrypted data.
2. For FC Online, check **Filename catalog**. Choose one INI or leave the field blank to use hash IDs. Other archive formats ignore this field.
3. Paste one archive path per line, drag files into **Input archives**, or use **Browse**. Browse replaces the list after you select files. Dragging adds to it. Single quotes, double quotes and unquoted paths work. Relative paths use the process working directory.
4. Choose an output folder. With **Create a folder for each .big** enabled, an entry named `data/kit.rx3` in `data_1.big` becomes `data_1/data/kit.rx3` under that folder. The same rule applies to other extensions.
5. Leave **Filter** empty for everything, or add rules. **Preview** shows the total and up to 500 matching names with stored sizes. Preview only reads the archive and its directory. It does not verify individual payloads.
6. Select **Extract**. The log shows any failures. **Cancel** leaves finished files in place. Current work stops between entries, chunks or copy blocks.

Existing files are skipped by default. If two archives share a stem, they use the same subfolder. With **Overwrite existing files** enabled, the last successful write wins. Separate output folders are useful for comparing different games with identically named archives.

## FIFA Online 4 / FC Online 4

For the Vietnam edition, keep the following files together from the same game update. Preserve the original archive names.

| File | Role |
| --- | --- |
| `data_second_VN.big` | Encrypted master directory for the first archive |
| `data_first_VN.big` | Collection of individual BH directories |
| `data_front_end.big` | The files to extract in this example |

**Select only `data_front_end.big`** in Input archives, choose **Automatic** or **FIFA Online 4 / FC Online 4**, check the **Filename catalog** field, and click **Preview**. The extractor finds the matching pair, opens the front-end directory and lists the contents. Click **Extract** to write them. The same lookup works for other payload archives whose BH directory uses the same naming scheme.

If several regions share a folder, include the desired `data_first` file in the input list with the payload. Selected index files are also extraction targets. Selecting `data_second_VN.big` exports the decrypted `data_first_VN.bh`. Selecting `data_first_VN.big` exports its BH files. A matching sidecar such as `data_front_end.bh` next to `data_front_end.big` takes priority over the pair. Keep stale sidecars out of the input directory.

### Filenames and hashes

The ViV4 directories store 64-bit DJB2 identifiers. The external **FCO4-Hashes.ini** contains 61,086 unique filename mappings and 48 candidate BH directory names. Preview shows the identifier alongside each path. The log distinguishes verified paths, catalog aliases and unknown IDs. An alias is a useful label whose original path is unconfirmed. Unknown files still extract under `_unknown/0x<16-digit-ID>.bin` or with a `.bh` extension for indexes.

With the supplied INI and the tested VN front-end archive, 282 paths matched their hashes and eight entries used descriptive aliases under `_unmapped`. All 290 files extracted. Of the 896 BH records in the first archive, 22 could be named with the supplied INI and sample archives. The rest retained their IDs. The extractor can locate a payload directory by its filename even when the catalog has no names for the files inside it.

### Selecting and editing the INI

The EXE and Python script read a single external UTF-8 file. At startup the **Filename catalog** field automatically points to `FCO4-Hashes.ini` if it exists beside the application. Use **Browse** or paste a different path to switch catalogs. Clear the field to use hexadecimal IDs. The extractor reads the selected file again on each **Preview** or **Extract**, so you can edit the catalog while the tool is open.

The `[BH]` section maps directory IDs to BH names. The `[Files]` section maps file IDs to archive paths. Add new filenames at the end of `[Files]`. Each mapping uses a 16-digit hexadecimal ID, a colon and a relative path. For example,

    [BH]
    7FA3889730A9609E:data/data_front_end.bh

    [Files]
    48CFA4BAB8765260:data/screenhelp/celebrations.xml

Lines beginning with `;` or `#` are comments. For repeated IDs in one section, the last value wins. A file without section headings is treated as a list of regular filenames. If an ID is missing from your selected INI, the file remains available under its hash.

## Filter examples

Rules are case-insensitive. Mix the following on separate lines. A file is included when **any** rule matches.

| Rule | Behavior |
| --- | --- |
| `0x48CFA4BAB8765260` | Selects the exact FC Online ID shown in Preview. The 0x prefix is optional. |
| `kit_` | Finds the text anywhere in a filename. |
| `kit_*_0` | Matches filename stems such as kit_2_2_0, including kit_2_2_0.rx3. |
| `*.ini` | Selects INI files in any subfolder. |
| `data/sceneassets/kit/*.rx3` | Matches a path in the archive. |
| `re:^kit_[0-9]+_[0-9]+_0\.rx3$` | Matches a specific filename pattern with Python regular expressions. |
| `re:^product\.ini$` | Matches the exact filename product.ini. |

Plain text is a substring search. Wildcards match the whole name or the name without its last extension. An asterisk matches any number of characters, a question mark matches one, and square brackets specify a character set. Plain and wildcard rules containing a slash or backslash use the archive path, where an asterisk can also span subfolders. Regular expressions search both the name and the path with forward slashes. Use the **re:** prefix only for regex rules. A broad rule such as `kit_` also includes every match of `kit_*_0`.

## What the tool reads

- Named EA BIG directories, including BIGF, BIG4, BIG0 with standard four-byte fields, numeric field-width variants and legacy C0FB. Extensions are only a file-picker convenience. A VIV, GOB or DAT must contain a supported archive.
- RefPack (including 10 FB and 90 FB), chunkzip (DEFLATE), chunkref, chunlzma, chunklzx (XMem via Windows Cabinet), chunklz4, chunzstd (Zstandard), chunkunc, stored blocks and chunoodl.
- Encrypted datax entries using the FIFA 15/16, FIFA Online 4/FC Online 4 and default profiles. Automatic mode checks the available profiles against the header digest. A failed check is reported as an error.
- Compression or encryption around an entire archive is removed before reading its directory. Each selected entry is also decoded. A BIG inside a BIG is saved as a decoded archive. Open it as another input to extract its own files.

**Oodle is optional.** For chunoodl, place a trusted copy of the Oodle core DLL matching the table above beside the EXE or the Python script. Local round-trip tests passed with x64 versions 9 and 4 and x86 version 4. The highest-numbered DLL matching the process architecture is used. Restart after replacing a loaded DLL. The proprietary DLL is excluded. Missing Oodle support is reported, and other entries can still be extracted.

## Scope and checks

Tested with FIFA 08 config.dat, FIFA Manager 13 BIGF, FIFA 12 and 13 BIG4, FIFA 16 encrypted and LZMA files, and the FC Online 4 VN sample set. Some variants, including BIG0, 90 FB, XMem LZX, LZ4, Zstandard and Oodle, were checked with constructed or generated data. Other games may use different formats.

Hashed directory support covers the FC Online ViV4 layout described above. Unknown encryption profiles and other hashed directory layouts are unsupported. A separate FC Online index is limited to 64 MiB. Unrecognized entry data without a known wrapper is copied as stored. Unsafe Windows paths, links and junctions below the destination are rejected. Use a separate extraction folder. The directory limit is 256 MiB or two million entries. Individual RefPack buffers, encrypted inputs and single chunks have a 1 GiB limit on x64 and a 256 MiB limit on x86. Available memory may impose a lower practical limit. Raw files are copied in blocks. Larger chunk streams spill to temporary disk space. Allow free space on the Windows temporary drive as well as at the destination.

## Run the Python source

Place FCO4-Hashes.ini next to BigExtractor.py for automatic selection. The source supports Python 3.8 and newer. The two builds used Python 3.8.0 x86 and 3.14.0 x64. Use an isolated environment and run the commands below from the source directory.

    python -m pip install PyQt5==5.15.11
    python BigExtractor.py

For Zstandard, Python 3.14 includes the required module. With Python 3.8–3.13 install the zstandard package as well. The x86 build used zstandard 0.22.0. Both EXEs include Zstandard.

## Rebuild

For the legacy version, use the 32-bit Python 3.8 interpreter. In that environment, the tested package versions were PyQt5 5.15.11, PyQt5-Qt5 5.15.2, PyInstaller 6.22.3 and zstandard 0.22.0. A minimal rebuild with the standard PyInstaller executable icon uses these commands.

    python -m pip install PyQt5==5.15.11 PyQt5-Qt5==5.15.2 pyinstaller==6.22.3 zstandard==0.22.0
    python -m PyInstaller --windowed --onefile --noupx --name BigExtractor-Win7-x86 --hidden-import zstandard.backend_c BigExtractor.py

For the x64 version, use a clean 64-bit Python 3.14 environment.

    python -m pip install PyQt5==5.15.11 pyinstaller==6.22.3
    python -m PyInstaller --windowed --onefile --noupx --name BigExtractor BigExtractor.py

PyInstaller writes the EXE to the dist directory. Copy FCO4-Hashes.ini beside the EXE for automatic selection. The architecture follows the interpreter used for packaging. See [Python on Windows](https://docs.python.org/3.14/using/windows.html) for interpreter compatibility.
