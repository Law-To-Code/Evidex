# The offline screen

Many people who answer for a company's data never open a terminal. `evidex screen` writes one HTML page for them: it shows the report and has a form for the questions only a person at the company can answer.

```sh
evidex screen --report report.json --questions questions.yaml -o evidex-screen.html
```

You can give it either file, or both. Send the page to the person who knows the answers (for example by your usual file share). They open it in any browser.

## What the page does

- **Shows the report**, the same as the HTML report from `evidex evaluate --html`.
- **Asks the open questions** from `evidex discover --questions`. Each box starts empty and shows an example answer in grey, so an example is never sent as an answer by mistake. The person types the true answer in the same way, or leaves the box empty to leave the question open, and fills in their name, role and the date.
- **Makes the answers file.** "Make the answers file" builds `answers.yaml` in the browser, to save or copy. The developer then runs `evidex discover ... --answers answers.yaml`, which checks every answer just as it checks a file written by hand, and names the person as the one who confirmed each answer.

## What it never does

- It sends nothing. The page loads nothing from the internet and has no way to do so: its security policy allows no connections, and its one script, pinned by a hash, only reads the form and builds text.
- It does not decide whether an answer is right. Only `evidex discover` reads the answers, and the report still marks every fact as confirmed by the named person, not by the tool.

## Which commands have a screen

[screen-parity.yaml](screen-parity.yaml) lists every command and whether the page does it (`full`, `partly` or `none`). A test fails when a command is missing from the list, and the number of commands with no screen may only go down. Today the page covers reading the report and answering questions; the list says which commands are next.
