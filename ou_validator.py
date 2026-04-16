#!/usr/bin/env python3
"""
OU Automation Tool - Active Directory OU Compliance Validator

This tool validates employee Organizational Units (OUs) against their profile data
and identifies potential misconfigurations.
"""

import csv
import re
import os
import glob
from collections import defaultdict, Counter
from typing import List, Dict, Tuple, Set, Optional
from pathlib import Path
from datetime import datetime
import argparse


class OUParser:
    """Parse and analyze Active Directory Organizational Unit strings."""

    @staticmethod
    def parse_ou(ou_string: str) -> List[str]:
        """
        Parse an OU string into its components.

        Example:
        OU=Agents,OU=Capital One Walmart,OU=Operations,OU=Users,OU=Clark 2,OU=Philippines,OU=APAC,DC=concentrix,DC=com
        Returns: ['Agents', 'Capital One Walmart', 'Operations', 'Users', 'Clark 2', 'Philippines', 'APAC']
        """
        if not ou_string:
            return []

        # Extract all OU components (exclude DC components)
        ou_components = re.findall(r'OU=([^,]+)', ou_string)
        return ou_components

    @staticmethod
    def get_domain(ou_string: str) -> str:
        """Extract the domain components (DC parts) from an OU string."""
        if not ou_string:
            return ""

        dc_components = re.findall(r'DC=([^,]+)', ou_string)
        return '.'.join(dc_components)

    @staticmethod
    def normalize_text(text: str) -> str:
        """Normalize text for comparison (lowercase, remove extra spaces)."""
        return ' '.join(text.lower().split())

    @staticmethod
    def strip_special_chars(text: str) -> str:
        """Remove non-alphanumeric characters to allow loose matching (e.g. ab&c == abc)."""
        return re.sub(r'[^a-z0-9 ]', '', text).strip()


class EmployeeRecord:
    """Represents a single employee record from the CSV."""

    def __init__(self, row: Dict[str, str]):
        self.client = row.get('Client', '').strip()
        self.country = row.get('Country', '').strip()
        self.campus = row.get('Campus', '').strip()
        self.work_location = row.get('Work Location', '').strip()
        self.job_title = row.get('Job Title', '').strip()
        self.person_id = row.get('Person ID', '').strip()
        self.distinguished_name = row.get('Distinguished Name', '').strip()
        self.distinguished_ou = row.get('Distinguished OU', '').strip()
        self.organization_unit = row.get('Organization Unit', '').strip()
        self.raw_row = dict(row)

        # Prefer distinguished_ou; fall back to organization_unit
        self.ou = self.distinguished_ou or self.organization_unit

        # Parse OU components
        self.ou_components = OUParser.parse_ou(self.ou)
        self.ou_components_normalized = [OUParser.normalize_text(c) for c in self.ou_components]

    def get_grouping_key(self) -> Tuple[str, str, str, str, str]:
        """Return the tuple used for grouping employees."""
        return (
            OUParser.normalize_text(self.client),
            OUParser.normalize_text(self.country),
            OUParser.normalize_text(self.campus),
            OUParser.normalize_text(self.work_location),
            OUParser.normalize_text(self.job_title)
        )

    def to_dict(self) -> Dict[str, str]:
        """Convert employee record to dictionary for output."""
        return {
            'Client': self.client,
            'Country': self.country,
            'Campus': self.campus,
            'Work Location': self.work_location,
            'Job Title': self.job_title,
            'Person ID': self.person_id,
            'Distinguished Name': self.distinguished_name,
            'Organization Unit': self.ou,
        }


class OUValidator:
    """Main validator for checking OU compliance."""

    def __init__(self):
        self.employees: List[EmployeeRecord] = []
        self.issues: List[Dict[str, str]] = []

    def load_csv(self, csv_file: str) -> None:
        """Load employee data from CSV file."""
        print(f"Loading employee data from {csv_file}...")

        with open(csv_file, 'r', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            for row in reader:
                self.employees.append(EmployeeRecord(row))

        print(f"Loaded {len(self.employees)} employee records.")

    def validate_client_in_ou(self, employee: EmployeeRecord) -> List[str]:
        """Check if the client name appears in the OU."""
        issues = []

        if not employee.client:
            return issues

        client_normalized = OUParser.normalize_text(employee.client)
        client_clean = OUParser.strip_special_chars(client_normalized)
        client_words = [w for w in client_clean.split() if len(w) >= 4]

        # Check if client name appears in any OU component
        found = False
        for component in employee.ou_components_normalized:
            component_clean = OUParser.strip_special_chars(component)
            # Substring match (with or without special chars)
            if (client_normalized in component or component in client_normalized or
                    client_clean in component_clean or component_clean in client_clean):
                found = True
                break
            # Word-level: any significant word (>=4 chars) from client found in component
            if any(word in component_clean for word in client_words):
                found = True
                break

        if not found:
            issues.append(f"Client '{employee.client}' not found in OU")

        return issues

    def detect_ou_outliers(self) -> None:
        """
        Group employees by profile and detect OUs that don't match the common pattern.
        """
        print("\nGrouping employees and detecting OU outliers...")

        # Group employees by their profile
        groups = defaultdict(list)
        for employee in self.employees:
            key = employee.get_grouping_key()
            groups[key].append(employee)

        print(f"Found {len(groups)} unique employee groups.")

        # For each group, find the most common OU
        for group_key, group_employees in groups.items():
            if len(group_employees) < 2:
                # Skip groups with only one employee
                continue

            # Count OU occurrences
            ou_counter = Counter(emp.ou for emp in group_employees)
            most_common_ou, most_common_count = ou_counter.most_common(1)[0]

            # If there's a clear majority (>50%), flag outliers
            if most_common_count / len(group_employees) >= 0.5:
                for employee in group_employees:
                    if employee.ou != most_common_ou:
                        issue = {
                            'Issue Type': 'OU Outlier',
                            'Reason': f'OU differs from most common for this group ({most_common_count}/{len(group_employees)} employees)',
                            'Actual OU': employee.ou,
                            'Expected OU Pattern': most_common_ou,
                            **employee.raw_row,
                        }
                        self.issues.append(issue)

    def validate_all(self) -> None:
        """Run all validation checks."""
        print("\nRunning validation checks...")

        # Check 1: Client name in OU
        print("Checking client names in OUs...")
        for employee in self.employees:
            client_issues = self.validate_client_in_ou(employee)
            for issue_reason in client_issues:
                issue = {
                    'Issue Type': 'Missing Client',
                    'Reason': issue_reason,
                    'Actual OU': employee.ou,
                    'Expected OU Pattern': '',
                    **employee.raw_row,
                }
                self.issues.append(issue)

        # Check 2: OU outliers within groups
        self.detect_ou_outliers()

        print(f"\nFound {len(self.issues)} potential OU issues.")

    def generate_report(self, output_file: str) -> None:
        """Generate a CSV report of all flagged issues."""
        print(f"\nGenerating report: {output_file}")

        if not self.issues:
            print("No issues found! All OUs appear to be correct.")
            return

        # Issue-specific columns first, then all original CSV columns
        issue_cols = ['Issue Type', 'Reason', 'Actual OU', 'Expected OU Pattern']
        orig_cols = [k for k in self.issues[0].keys() if k not in issue_cols]
        fieldnames = issue_cols + orig_cols

        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(self.issues)

        print(f"Report generated successfully with {len(self.issues)} issues.")

        # Print summary
        issue_types = Counter(issue['Issue Type'] for issue in self.issues)
        print("\nIssue Summary:")
        for issue_type, count in issue_types.items():
            print(f"  {issue_type}: {count}")


def find_newest_csv(directory: str, pattern: str = "*.csv") -> Optional[str]:
    """
    Find the newest CSV file in the specified directory.

    Args:
        directory: Directory path to search in
        pattern: Glob pattern to match files (default: "*.csv")

    Returns:
        Path to the newest file, or None if no files found
    """
    search_path = os.path.join(directory, pattern)
    files = glob.glob(search_path)

    if not files:
        return None

    # Get the newest file by modification time
    newest_file = max(files, key=os.path.getmtime)
    return newest_file


def get_downloads_folder() -> str:
    """
    Get the path to the user's Downloads folder.

    Returns:
        Path to the Downloads folder
    """
    home = Path.home()
    downloads = home / "Downloads"

    # If Downloads doesn't exist, try common alternatives
    if not downloads.exists():
        # Try lowercase on Linux
        downloads_alt = home / "downloads"
        if downloads_alt.exists():
            return str(downloads_alt)

    return str(downloads)


def main():
    """Main entry point for the OU validation tool."""
    parser = argparse.ArgumentParser(
        description='Validate Active Directory OU compliance for employees',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Use a specific file
  %(prog)s /path/to/employee_data.csv

  # Auto-detect newest CSV in Downloads folder
  %(prog)s

  # Auto-detect newest file matching pattern
  %(prog)s --pattern "OU_Report*.csv"

  # Specify a custom search directory
  %(prog)s --dir /path/to/reports
        """
    )
    parser.add_argument(
        'input_file',
        nargs='?',
        help='Path to the input CSV file with employee data (optional if using --dir or default Downloads)'
    )
    parser.add_argument(
        '-d', '--dir',
        help='Directory to search for CSV files (default: ~/Downloads)'
    )
    parser.add_argument(
        '-p', '--pattern',
        default='*.csv',
        help='File pattern to match when auto-detecting (default: *.csv)'
    )
    parser.add_argument(
        '-o', '--output',
        default='ou_issues_report.csv',
        help='Path to the output report file (default: ou_issues_report.csv)'
    )

    args = parser.parse_args()

    # Determine input file
    input_file = None

    if args.input_file:
        # User specified a file directly
        input_file = args.input_file
    else:
        # Auto-detect newest file
        search_dir = args.dir if args.dir else get_downloads_folder()

        print(f"Searching for newest {args.pattern} file in: {search_dir}")

        if not os.path.exists(search_dir):
            print(f"Error: Directory '{search_dir}' not found.")
            print("Please specify a valid directory with --dir or provide an input file.")
            return 1

        input_file = find_newest_csv(search_dir, args.pattern)

        if not input_file:
            print(f"Error: No files matching '{args.pattern}' found in '{search_dir}'")
            print("Please specify a different directory or pattern.")
            return 1

        print(f"Found: {input_file}")

        # Display file info
        file_size = os.path.getsize(input_file) / 1024  # Convert to KB
        mod_time = datetime.fromtimestamp(os.path.getmtime(input_file))
        print(f"Last modified: {mod_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"File size: {file_size:.1f} KB")

        # Ask for confirmation
        response = input("\nUse this file? [Y/n]: ").strip().lower()
        if response and response not in ['y', 'yes']:
            print("Operation cancelled.")
            return 0

    # Validate input file exists
    if not Path(input_file).exists():
        print(f"Error: Input file '{input_file}' not found.")
        return 1

    # Run validation
    validator = OUValidator()
    validator.load_csv(input_file)
    validator.validate_all()
    validator.generate_report(args.output)

    print("\nValidation complete!")
    return 0


if __name__ == '__main__':
    exit(main())
