#! /bin/bash
export PATH=".:$PATH"

DATE=$( date +%Y%m%d )
VERSION_FILE="whoisdomain/version.py" # single source of the version

currentVersion()
{
    grep -oE '[0-9]+\.[0-9]{8}\.[0-9]+' "${VERSION_FILE}"
}

setupVersionNumberToday()
{
    VERSION="1" # we start with version 1, only breaking changes will increment the first digit
    VERSION="2" # we start with version 1, only breaking changes will increment the first digit

    # while preparing the test.pypi we increment the day sequence if needed,
    # only a last version actually later will get published to the actual pypi (non test)

    TODAY_SEQ=$(
        ls dist/*${DATE}*.whl 2>/dev/null |
        awk -F\- '{ print $2 }' |
        awk -F\. '{ print $3 }' |
        awk '{ if ($1 > a) { a = $1 }} END { print a }'
    )

    if [ -z "${TODAY_SEQ}" ]
    then
        TODAY_SEQ="1"
    else
        TODAY_SEQ=$(( TODAY_SEQ + 1))
    fi

    V="${VERSION}.${DATE}.${TODAY_SEQ}"

    # DID YOU UPDATE THE README ?
    grep "${V}" README.md || {
        echo "MISSING VERSION UPDATE IN README for this version: ${V}"
        exit 1
    }

    # same format as ruff format produces (CI runs ruff format --check)
    cat <<! >"${VERSION_FILE}"
# This module only makes the version available for dynamic versioning
VERSION = "${V}"
!

}

buildDist()
{
    python -m build
    ls -l dist
}

main()
{
    what="$1"

    [ "$what" != "force" ]  && {
        # is the current version from today
        currentVersion | grep "${DATE}" && {
            # any changes in the actual code
            git status whoisdomain README.md | grep modified || {
                exit 0
            }
        }
    }

    setupVersionNumberToday
    buildDist
    V=$(currentVersion)

    git add .
    git commit -a -m "version ${V}"
    git tag -m "version ${V}"  ${V}
    git push --tags
}

main $*
