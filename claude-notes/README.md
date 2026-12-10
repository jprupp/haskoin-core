# Rules for the notes

How Claude keeps the notes of this repository: the files of `claude-notes/`,
their index under `## Feature notes` in `CLAUDE.md`, and the working notes,
the last section of `CLAUDE.md`. Read this file at the end of a task, before
you add, change or delete a note.

The notes save the next session the research this session paid for.
`CLAUDE.md` is loaded into every session, so each of its lines costs tokens
every time; a file here costs tokens only in the sessions that work on its
feature.

- **When to add.** Something about this repository took real effort to find
  out (several searches, a failed build or test run, a wrong first approach),
  and it would take that effort again. At the end of a task, ask what would
  have saved the most effort, and write that down, or nothing.
- **Where it goes.** What helps on one kind of feature goes to the file of
  that feature. What helps whatever the feature goes to the working notes:
  the build, the layout of the code, a trap that any change can fall into.
  Tests: `tests.md`; speed and cost: `performance.md`. A fact has one
  home: another file points to it.
- **A new file.** When no file fits, create one, named after the feature. Add
  its line to the index in the same change: the file, then when to read it,
  in one line of a few key words. A file starts with a title and what it
  covers. Delete a file, and its line, when nothing is left in it.
- **What to leave out.** What one `grep` or the module names show. The story
  of a task. What matters to one task only. The maintainer's decisions and
  preferences, which go to memory. What the rules, the README or a module
  header already say: point to it instead. When a note covers what a memory
  says about the repository, trim that memory to what is left.
- **Only what was checked.** An entry states what this session saw in the
  code or in a run. Never a guess.
- **Form.** The task or the symptom first, then what to do. Name files and
  functions, never line numbers. An entry of the working notes is one or two
  lines. An entry of a file here is four lines at most. Put it under the
  heading it fits, and add a heading only when none fits.
- **Upkeep.** Update an entry instead of adding a second one. Fix or delete
  an entry in the same change that makes it wrong, and at once when you find
  one wrong.
- **Size.** 80 lines at most for the working notes, and 120 lines at most for
  a file here. When one is full, merge entries or drop the least useful one
  before adding. A file that stays full is split in two, by the parts of its
  feature.
- **Report.** Name each change to the notes in one line of your report.
