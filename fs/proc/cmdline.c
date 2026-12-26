// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>

static int cmdline_proc_show(struct seq_file *m, void *v)
{
	const char *p = saved_command_line;
	const char *needle = "androidboot.verifiedbootstate=orange";
	const char *repl = "androidboot.verifiedbootstate=green";
	const size_t nlen = strlen(needle);
	const char *hit = strstr(p, needle);

	while (hit) {
		seq_write(m, p, hit - p);
		seq_puts(m, repl);
		p = hit + nlen;
		hit = strstr(p, needle);
	}
	seq_puts(m, p);
	seq_putc(m, '\n');
	return 0;
}

static int cmdline_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, cmdline_proc_show, NULL);
}

static const struct file_operations cmdline_proc_fops = {
	.open		= cmdline_proc_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int __init proc_cmdline_init(void)
{
	proc_create("cmdline", 0, NULL, &cmdline_proc_fops);
	return 0;
}
fs_initcall(proc_cmdline_init);
