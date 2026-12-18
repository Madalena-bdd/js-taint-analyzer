# Community Tests Repository

Welcome to the Community Repository for Testing the Projects of the Software Security course 2026/27.

Note that __this repository is not supervised by the lecturers of the course, hence no guarantees of correctness of the provided examples are provided__. Apply your best judgement when using these tests.

Tests should follow the published specification. If the purpose of a test is to validate your group's bonus work, add it to your project's repository instead, in folder `slices-bonus`.

## Submitting a test

If you want to submit a test, just create folder `TXX-NN` where `XX` is your group number and `NN` is the test sequence number for your group.  
For example, the 3rd test submitted by group 47 should be in folder `T47-03`.

1. Add the following files to that folder

   - `<slice>.js` with the JavaScript slice to analyse
   - `<slice>.patterns.json` with the patterns to verify  
   - `<slice>.output.json` with the expected output

2. Commit the test to the repository, with a brief commit message explaining the goal of the test.

### Before submitting a test

Before submitting a test please check if it is syntactically correct:

    python3 validate.py -p <path_to_test>/<slice>.patterns.json -o <path_to_test>/<slice>.output.json

- Option `-p` tests the (syntactic) correctness of the patterns file
- Option `-o` tests the (syntactic) correctness of the output file

## Running a test

To run a test you should run:

    python3 ./js_analyser.py <path_to_test>/<slice>.js <path_to_test>/<slice>.patterns.json

where

- `<path_to_test>` is the path to the test folder you want to use (e.g., `T47-03`).

The output is written to `./output/<slice>.output.json`.

## Checking equality of output

You can also use `validate.py` to check the equality of your output (`-o`) with respect to the intended one (`-t`) (notice that the order of the lists may differ hence `diff` may return incorrect results). To compare your result with the one in `<path_to_test>/<slice>.output.json` use:

    python3 validate.py -o <path_to_your_output>/<slice>.output.json -t <path_to_test>/<slice>.output.json

If you want to test __partial solutions__ you can also use the flags

- `--ignore_lines`, that does not verify if the lines of the instructions match between your output and the expected one;
- `--ignore_implicit`, that does not verify if each flow is correctly tagged as `"implicit"` or `"explicit"`;
- `--ignore_sanitizers`, that does not verify if the list of sanitizers of each flow matches.

## Spotting incorrect Outputs/Mistakes

In case you find a mistake, please submit an issue detailing the error and assign it to the person that submitted the original test.

If it is clear that it is an error, you can also submit a pull request with the fix and commit message `fixes #Y` where Y is the issue number.
