# Use guide

This guide takes you through PiglorOS in your web browser, in the page titled **PiglorOS
Workbench**: a room, your preferences, some options, a preview, a simulated action, two Forks and
their evidence, an export, a Replay, taking back consent and erasure.

## Simulated

Everything here is **simulated**. Nothing you do reaches the real world. A "simulated action" moves
something inside the simulation only. A recommendation is a calculation from what you typed. It is
not advice, and nothing has measured how good it is.

## Before you start

You need:

- the **PiglorOS** icon on the desktop of the computer that runs it;
- your **id**, 26 letters and digits, from the person who set the computer up.

A Decision Preview, a simulated action, Forks and their evidence work only if the computer was set
up for them. A normal setup is not, and an Air-Gapped computer can't be yet. If you are refused with
"This Gateway is not set up to do this.", skip to [Export](#8-export-your-data).

## 1. Sign in

Open the **PiglorOS** icon. It shows the page in a browser. Type your id in **Your id** and choose **Sign in**. Tick
**Remember me on this computer** only if nobody else uses it.

The top of the page shows the mode: **Local mode** or **Air-Gapped mode** (no network). If it lists
"Some features won't work", tell the person who set the computer up.

On the side you see **Your things**: what you made, with a **Check** button for each. This list is
kept **only in this browser**. PiglorOS cannot list what you made, so **Forget me** removes a list
that cannot be rebuilt.

## 2. Write a Scenario Room

A Scenario Room describes the situation to simulate. Open **Author**, then **Scenario Room**.

Most fields are filled in already. You can leave them. Under **Consent the room names**, keep the
one marked "no export". To compare Forks later, press **Add a society with a trust value** once: a
Fork needs exactly one society. Choose **Save Scenario Room**.

You can also start from an example. Choose one under **Curated starter worlds** and **Load starter
world**. It only fills the forms: nothing is saved until you save each one. An example room already
has its one society, so don't add another. It is an example, not a prediction about the real world.

Each save makes a new **revision**. An earlier revision never changes. To change something, pick the
old one under **Start from**, edit it and save.

## 3. Write a Preference and options

**Preference**: what matters to you. Give each thing a short name under **Dimension**, such as
`quiet` or `cost`, and a **Weight** from -1 (you want to avoid it) to 1 (you want it). Choose
**Save Preference**.

**OptionSpec**: what you are choosing between. Give between 2 and 16 options. Each has a **Key**
(a short name), a **Label** and **Tags**. Choose **Save OptionSpec**.

Names used as keys, dimensions and tags start with a small letter and hold only small letters,
digits, `_`, `.` and `-`.

A tag counts only if it is **exactly** one of your dimension names. The **Lean hint** is not used
in the score.

## 4. Ask for a Decision Preview

Open **Stage**. Under **Ask for a Decision Preview**, choose your Scenario Room, Preference and
OptionSpec, keep the profile whose name starts with `deterministic`, and choose **Ask for a
preview**.

The result shows:

| You see | It means |
| --- | --- |
| **Recommended option** and **Match Scores** | For each option, the average weight of its tags that match your Preference. |
| **Toss-up** | The best two are less than 0.02 apart. No option is clearly ahead. |
| **Insufficient evidence** | No tag matches any dimension of your Preference. There are no scores. |
| **The Recommendation is withheld** | Something it was made from has been erased. |
| **Uncertainty: not available** | Nothing measures it. |
| **Calibration Report: not available** | No prediction has been checked against what happened. |

## 5. Propose a simulated action

Under **Propose a simulated action**, pick the world body and the kind: **impulse** adds to the
body's speed, **target_velocity** sets it. **X** and **Z** are speeds in metres per second. Enter
`1` for **Catalogue version** and `1` for **World Tick**, unless your operator says otherwise.
Choose **Submit simulated action**.

The action appears as an Event in the **Factual Timeline** of the preview. A Timeline is the list
of what was recorded, in order.

**The Projection stays empty after a simulated action.** You will see "0 entries on the first
page". A Projection is the state worked out from the Timeline, and at first launch nothing works
out an outcome from your action. This is expected, not a fault.

The **World stage** shows three areas with no value: the Factual Timeline has none. Comparing Forks
shows values.

## 6. Compare two Forks

A **Fork** is a copy of the simulation that goes on differently. Open **Compare**. You need a
Decision Preview with at least one simulated action, from a room with exactly one society.

Under **Compare two Forks**, choose your preview and the **Number of Ticks**. You get an
**Ordinary** and an **Adversarial** Fork. Each has a name and a value for **Area A**, **Area B** and
**Area C**; set at least one value of each Fork. An empty value is left to the area. Choose
**Compare the Forks**, then use **Read comparison again** until the comparison says **Complete**.

You see the area values of each Fork for every Tick, in a table and on a stage, with a slider for
the Tick. The Gateway makes no statistics over the Forks yet. The Forks change nothing in the Factual
Timeline.

## 7. Look at the evidence

Open **Inspect**. Choose a **Decision Preview**, and under **Forks of** your comparison if you want
its Forks too, then **Read evidence**. It shows the Replay claim, the profile, your consent, what
each simulation rule read in the Forks (**Reactions**), what each area knew, and the Plugins. It is
what the simulation recorded, not proof that one thing caused another.

## 8. Export your data

Do this **before** you take back consent or erase.

> **A copy of an export can't be recalled.** Once a file is saved on your computer or passed on,
> no later erasure and no withdrawn consent removes it.

Open **Finish**, then **Export your data**. Keep **Events of your Timelines**, **Preference and
OptionSpec revisions** and **Requests and results of your Forks** ticked: together they are
everything an export can hold.
Tick **I understand that copies I save cannot be recalled** and
choose **Make the export**.

A large history does not fit in one export. It is then a **series** of exports, called **volumes**:
the export you just made is volume 1, and the page says "Volume 1 of a series."

Then, with the export shown under **Show export**, choose **Save export**. It saves that export and,
in a series, every later volume, making the volumes that are not made yet. So stay on **Finish**
and keep the page open until it says "The series has no more volumes.": opening another part of the
page stops the save without a message. To get all of it, start from volume 1. Your browser
downloads one file for each volume, `export-<id>.zip`; if it asks whether the page may download
several files, allow it, and check afterwards that you have a file for every volume. Unpacked, each
file holds:

- `signature.json`: the computer's signature over that volume's list of contents;
- `members/<number>.cbor`: each part of that volume. Number 0 is its list of contents.

A series holds everything of the kinds you ticked that was there when you made volume 1. The volumes are made one after
another, so something you add meanwhile may be in it too, and data that is erased meanwhile has no
bytes in it. Save every volume **before** you take back consent or erase.

The `.cbor` files are in a machine format, not for reading in a text editor. On an Air-Gapped
computer the download is in the browser's own folder: ask your operator to copy it to you. An export
is not a complete copy of everything about you on the computer: Scenario Rooms, previews, the Forks'
own Timelines and what you did in other people's Timelines are not in it.

Before it saves, the page checks that the list of contents is the one the export names. It does not
check the signature. Read what it says afterwards:

- "Members not saved" names parts that have lost their data since; the saved export is then not
  completely checked;
- "Members with no bytes now" names parts that are listed but whose data is erased or withheld;
- "The export is unsigned" means there is no `signature.json`, and nothing proves who made the
  export. Tell the person who set the computer up;
- "Nothing was saved", or "This volume was not saved" for a later volume, says why:
  - the export "did not match its list of contents, or kept changing": choose **Save export** again;
  - it "has no list of contents any more": saving again can't help. Choose **Make the export** and
    save the new one;
  - the answer about its signature "contradicts itself": the computer is at fault. Tell the person
    who set it up;
- "Try again later", under a problem the computer answered with: it is busy, or took too long. Wait,
  then go on;
- "The series is not fully saved" names the volume to go on from: choose that export under **Show
  export** and press **Save export**. The volumes already saved stay good.

## 9. Replay a Timeline of an export

A **Replay** runs the recorded Events of one Timeline of an export again and checks the result.

It works only if the computer was set up for it. The program must have been built with a release
profile table that holds `replay-v1`, your trust state must accept that profile, and the computer
must hold your keys. A normal setup is refused with "This Gateway is not set up to do this."

Make the export after that setup, with **Events of your Timelines** ticked. Then, under **Finish**,
**Replay a Timeline**:

- **Export**: choose your export, or type its id. In a series, choose the volume that holds the
  Timeline.
- **Timeline**: choose a Timeline that is in that export, or type its id. The Timeline of your
  simulated actions is under **Timelines** in **Your things**.
- **Weakest claim to accept**: leave it at **exact** unless you accept less.

Choose **Start the Replay**, then use **Check Replay status** until the Replay says **Complete**,
**Degraded** or **Failed**. **Show Replay** lists the Replays you started.

**Complete** says that a check was recorded, not that it succeeded. Read **Verification**:
"reproduced exactly" means the same results came out again; anything else says why not. **Replay
claim** says how much can still be checked, and a matching result never makes it stronger.

| You see | It means |
| --- | --- |
| "A needed file is missing." | The export holds no record to replay that Timeline from. A Timeline too large for one volume is split across volumes and has none. |
| "What is left is not enough to Replay this." | The export's claim is weaker than the one you chose. |
| "Not found, or not available to you." | The export or the Timeline is not yours, or the Timeline is not in that export. |
| "This Gateway is not set up to do this." | The computer can't replay, or another release of the program made the export. Make a new one. |

## 10. Take back consent

Under **Your consents**, each consent says whether it "allows export". The page cannot tell you
what else a consent covers. On a standard setup:

- the one that **does not allow export** covers saving rooms, preferences and options, asking for
  previews and comparing Forks. Without it, your previews can no longer be read and no simulated
  action is taken;
- the one that **allows export** covers making an export, saving it and replaying it.

Choose **Take back consent**, tick the box and choose **Take it back**. **This cannot be undone.**
From then on, what the consent covered is refused. Taking back consent stops future use. It
**deletes nothing**. The exports you made under it can't be saved any more, so save every volume
first.

## 11. Erase your data

Under **Erase your data**, choose what to erase, tick **I understand what will be lost** and choose
**Request erasure**. **This cannot be undone**, and you have one active request at a time.
Requesting an erasure also **throws away your other unsettled requests**.

Either choice covers your Scenario Rooms and the other Timelines you made, including those of your
simulated actions: they can no longer be used. What is destroyed depends on the choice:

- **Your private data**: your Preferences and OptionSpecs, and the key that protects them, your
  consent purposes, your rooms and what is recorded in your Timelines. Without the key, none of that
  can be read again, in the database or in earlier copies of the database.
- **Data you shared by consent**: only what is recorded as shared by consent, including who your
  exports were shared with. It does **not** destroy your private Timeline records, your
  Preferences, your OptionSpecs or your key.

What stays:

- the record of your consents, and the bare structure of the audit record;
- public records and combined statistics;
- every copy outside this computer, such as export files you saved.

Use **Check erasure status**. The request passes through states until it ends. An end of **Partial
failure** is normal: the computer says it erased what it can prove, and that it cannot prove that
no other copy survives. "The deletion is not final yet" means the record that keeps an old backup
from bringing the data back is not yet safe; ask your operator.

## What the states mean

| State | Meaning |
| --- | --- |
| Submitted | Sent, or waiting for an answer. Nothing is promised yet. |
| Admitted | Accepted. Nothing is recorded yet. |
| Committed | Recorded as an Event with a place in a Timeline. |
| Projected | The Projection has read the Timeline up to this Event. It can still be empty. |
| Complete | Finished. |
| Degraded | Part of it is erased or withheld, so it shows less than before. |
| Failed | It did not succeed and nothing will finish it. |
| Rejected, Refused | It was not done. |
| Refused for now | It was not done. The same request may work later. |
| Not sent | The Gateway was not reached. Nothing was sent. |
| Outcome unknown | We don't know if it went through. |
| Waiting for an earlier request | Retry or discard the unsettled request first. This one was not sent. |
| Authorized, Access frozen, Destruction dispatched, Awaiting acknowledgements | Steps of an erasure. From "Access frozen" the data can no longer be used but is not yet erased. |

## When something goes wrong

**Unsettled requests** appear on the side. **Retry** sends exactly the same request again, so
nothing is done twice. **Discard** forgets it; if it had gone through and you make it again, you
may get it twice. They are dropped after 24 hours.

A request that was refused for now is kept there too, and holds back a different one of the same
kind until you retry or discard it. A request refused because the Gateway does not support its
version is never sent again from this browser, also when you press the button again, so it has no
**Retry**.

| You see | What to do |
| --- | --- |
| "That isn't the id set up here." | Check the id. |
| "This computer isn't set up yet." | Ask your operator. |
| "This Gateway is not set up to do this." | This computer does not offer that step. |
| "The consent or permission for this was taken back." | It stays refused. |
| "This was erased." | It cannot be brought back. |
| "An erasure has to be requested again" | The computer was put back to an older copy. Request the erasure again, wait for it to finish, then sign in again. |
| "The web server did not answer." | Ask your operator to check that it runs. |

When the page learns of an erasure, it says "Data was erased" and reads everything again.
