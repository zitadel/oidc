# issue-approved decision for one PR: prints "state<TAB>description" (description ≤140 chars, status API limit)
# input: the pullRequest GraphQL node from pr-issue-gate.sh; args: $repo, $staff (bool)
# the "accepted" label name is also in the workflow's job `if:`
.author.login as $author
| if .author.__typename == "Bot" or ($author | endswith("[bot]")) then "success\tbot"
  elif $staff then "success\tmaintainer"
  else
    ([.closingIssuesReferences.nodes[]
      | select(.state == "OPEN" and .repository.nameWithOwner == $repo
          and (any(.labels.nodes[].name; . == "accepted") or any(.assignees.nodes[].login; . == $author)))
      | .number] | first) as $ok
    | if $ok then "success\tapproved issue #\($ok)"
      elif (.closingIssuesReferences.nodes | length) > 0 then "failure\tlinked issue is not approved yet"
      else "failure\tno linked issue" end
  end
