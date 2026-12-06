GHIDRA DWARF1 MWCC Extension
=======================

This extension adds DWARF1 analyzer to Ghidra (built-in Ghidra DWARF analyzer does not support this version of DWARF
debug format).

Updated from [this fork](https://github.com/dbalatoni13/ghidra-dwarf1/tree/master) with these features:

1. Fixed enums parsing and imporing
2. Anonymous enums/unions/structure/classes now will have unique names based on DIE offset in debug section
3. Fixed and (slightly) expanded code for variable imporing 
4. Added support for DWARF1 MWCC extensions. These were used by MetroWerks CodeWarrior PS2 SDK.
5. Added source line info support (MWCC PS2 `.line` section)
6. Updated to Ghidra 12.2
7. VSCode support
8. Some QOL changes

It may not work with other files, probably has some bugs and is incomplete. Use it on your own risk. 
I suggest making a backup of your Ghidra database before using it, or work on fresh DB to be safe.

Usage
-----

* Download the built extension from GitHub
  * Visit the [Releases](../../releases) page, normally use the latest release
  * Download the built extension zip file, the name will be similar to:
    `ghidra_12.2_PUBLIC_YYYYMMDD_ghidra-dwarf1.zip`
* If you don't already have Ghdira, download and install Ghidra from
  https://ghidra-sre.org/
* Install the extension into Ghidra
  * Start Ghidra
  * Open `File->Install Extensions...`
  * Press the `+` icon found in the top right of the `Install Extensions` window
  * Navigate to the file location where you downloaded the extension zip file
    above and select it
  * Press `OK`
  * You will be prompted to restart Ghidra for the changes to take effect
* Before running analysis, select `DWARF1` in the analysis options. Clear
  `Import MWCC extensions` to skip MWCC-specific types, variable locations, and
  PS2 source line information. The option is enabled by default and is saved
  with the program.

Build
-----

### Prerequisites

Before you begin, ensure you have the following installed:

* **Java Development Kit (JDK) 25**: Set `JAVA_HOME` to the JDK 25 installation directory or make JDK 25 the default on your `PATH`.
* **Ghidra 12.2**: Point `GHIDRA_INSTALL_DIR` to the extracted `ghidra_12.2_PUBLIC` directory.
* **Visual Studio Code** (optional): With the following extensions installed:
    * **Extension Pack for Java** (includes Language Support for Java, Debugger for Java, etc.)
    * **Gradle for Java**
    * **Python** (if you plan to work with PyGhidra scripts)
    * **Debugpy** (for Python debugging)

### Project Setup

1.  **Set `GHIDRA_INSTALL_DIR` Environment Variable**:
    The build system relies on knowing the location of your Ghidra installation. Set the `GHIDRA_INSTALL_DIR` environment variable to the absolute path of your Ghidra installation directory.

    * **Linux/macOS (Bash/Zsh)**:
        ```bash
        export GHIDRA_INSTALL_DIR=/path/to/your/ghidra_installation
        ```
    * **Windows (PowerShell)**:
        ```powershell
        $env:GHIDRA_INSTALL_DIR = "C:\path\to\your\ghidra_installation"
        ```
    * **Windows (Command Prompt)**:
        ```cmd
        set GHIDRA_INSTALL_DIR=C:\path\to\your\ghidra_installation
        ```

2.  **Open Project in Visual Studio Code**:
    Navigate to the root directory of your cloned repository in your terminal and open it with VS Code:
    ```bash
    cd /path/to/your/cloned-repo
    code .
    ```
    VS Code's Java and Gradle extensions will automatically detect the project and configure the workspace. Allow some time for the Java Language Server to initialize and resolve dependencies.

3.  **Build the Extension**:
    You can build the extension using the Gradle Wrapper from your terminal:
    ```bash
    ./gradlew buildExtension
    ```
    In Windows PowerShell, run `.\gradlew.bat buildExtension`. The installable ZIP is written to `dist/`.
    To select a different Ghidra installation for a single build, pass
    `-PGHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC`. This overrides the environment variable.
    Alternatively, in VS Code, open the "Gradle" view (the elephant icon in the Activity Bar), expand your project, and run the `buildExtension` task.

4.  **Run and Debug in VS Code**:
    * Open the **Run and Debug** view (`Ctrl+Shift+D` or `Cmd+Shift+D`).
    * Select the desired configuration from the dropdown:
        * **"Ghidra"**: To launch Ghidra with your extension loaded for Java debugging.
        * **"Ghidra Attach"**: To attach to an already running Ghidra instance.
    * Click the green "Start Debugging" play button.

    The "Ghidra" configuration will automatically run the `buildExtension` task before launching Ghidra, ensuring you're debugging the latest version of your code.

License
-------
The MIT license. See LICENSE.txt.
