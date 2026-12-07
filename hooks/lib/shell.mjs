// Minimal shell command splitter for PreToolUse guards.
// Goal: see the commands an agent really runs, through the wrappers it likes
// to use (bash -c, eval, env X=1, npx, $(...)). Anything it cannot parse
// throws, and the guards turn a throw into a deny (fail closed).

const WRAPPERS = new Set(["sudo", "command", "exec", "nohup", "time", "nice", "xargs", "npx", "bunx", "env"]);
const SHELLS = new Set(["bash", "sh", "zsh", "dash"]);
const MAX_DEPTH = 4;

/** Split a command line into simple commands: string[][] (one argv per command). */
export function splitCommands(source, depth = 0) {
  if (depth > MAX_DEPTH) throw new Error("command nesting too deep");
  const commands = [];
  let argv = [];
  let word = "";
  let hasWord = false;

  const endWord = () => {
    if (hasWord) argv.push(word);
    word = "";
    hasWord = false;
  };
  const endCommand = () => {
    endWord();
    if (argv.length > 0) commands.push(argv);
    argv = [];
  };
  const readSubstitution = (start, open, close) => {
    let level = 1;
    let index = start;
    while (index < source.length && level > 0) {
      if (source[index] === open && open !== close) level += 1;
      else if (source[index] === close) level -= 1;
      index += 1;
    }
    if (level !== 0) throw new Error("unterminated substitution");
    commands.push(...splitCommands(source.slice(start, index - 1), depth + 1));
    return index;
  };

  let index = 0;
  while (index < source.length) {
    const char = source[index];
    if (char === "\\") {
      word += source[index + 1] ?? "";
      hasWord = true;
      index += 2;
    } else if (char === "'") {
      const end = source.indexOf("'", index + 1);
      if (end === -1) throw new Error("unterminated quote");
      word += source.slice(index + 1, end);
      hasWord = true;
      index = end + 1;
    } else if (char === '"') {
      index += 1;
      while (source[index] !== '"') {
        if (index >= source.length) throw new Error("unterminated quote");
        if (source[index] === "\\") {
          word += source[index + 1] ?? "";
          index += 2;
        } else if (source[index] === "$" && source[index + 1] === "(") {
          index = readSubstitution(index + 2, "(", ")");
        } else if (source[index] === "`") {
          index = readSubstitution(index + 1, "`", "`");
        } else {
          word += source[index];
          index += 1;
        }
      }
      hasWord = true;
      index += 1;
    } else if (char === "$" && source[index + 1] === "(") {
      index = readSubstitution(index + 2, "(", ")");
      hasWord = true;
    } else if (char === "`") {
      index = readSubstitution(index + 1, "`", "`");
      hasWord = true;
    } else if (";|&()\n".includes(char)) {
      endCommand();
      index += 1;
    } else if (char === " " || char === "\t") {
      endWord();
      index += 1;
    } else if (char === "<" || char === ">") {
      endWord();
      index += 1;
    } else {
      word += char;
      hasWord = true;
      index += 1;
    }
  }
  endCommand();
  return commands.flatMap((command) => unwrap(command, depth));
}

/** Strip env assignments and wrappers; recurse into `bash -c` and `eval`. */
function unwrap(command, depth) {
  let argv = [...command];
  for (;;) {
    while (argv.length > 0 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[0])) argv.shift();
    if (argv.length === 0) return [];
    const name = argv[0].split("/").pop();
    if (name === "env" && argv.length === 1) return [["env"]];
    if (name === "timeout") {
      argv = argv.slice(2);
    } else if (WRAPPERS.has(name)) {
      argv.shift();
      while (argv[0]?.startsWith("-")) argv.shift();
    } else if (SHELLS.has(name)) {
      const flag = argv.findIndex((part) => /^-[a-z]*c$/.test(part));
      if (flag === -1) return [argv];
      return splitCommands(argv[flag + 1] ?? "", depth + 1);
    } else if (name === "eval") {
      return splitCommands(argv.slice(1).join(" "), depth + 1);
    } else {
      argv[0] = name;
      return [argv];
    }
  }
}
